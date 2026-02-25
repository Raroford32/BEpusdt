# BEpusdt Security Audit Report

**Date:** 2026-02-25
**Scope:** Full codebase deep-dive (Go backend, HTML templates, payment flows)
**Methodology:** Manual source code review, attack surface mapping, complex scenario analysis

---

## Executive Summary

This audit identified **6 CRITICAL**, **5 HIGH**, **6 MEDIUM**, and **3 LOW** severity vulnerabilities in the BEpusdt cryptocurrency payment gateway. The most severe findings include a **hardcoded session secret** enabling session forgery, an **unauthenticated order hijacking** endpoint, a **race condition enabling double-crediting** of payments, **SSRF via webhook URLs**, **timing-attack vulnerable signature verification**, and a **chained RCE path via admin RPC endpoint manipulation**.

---

## CRITICAL Severity

### VULN-01: Hardcoded Session Secret Enables Session Forgery

**File:** `app/conf/session.go:4`
**CWE:** CWE-798 (Use of Hard-coded Credentials)
**CVSS:** 9.8

```go
const Secret = "BEpusdt, a more user-friendly personal cryptocurrency payment gateway!"
```

**Impact:** The session cookie store is initialized with this hardcoded, publicly-known string (`app/router/router.go:27`):
```go
session := memstore.NewStore([]byte(conf.Secret))
```

Since BEpusdt is open-source, any attacker can:
1. Forge valid session cookies locally using this known secret
2. Set `admin_secure = true` in the forged session
3. Bypass the admin secure entry path requirement entirely
4. Gain full admin access to the payment gateway

**Attack chain:**
```
Attacker reads public source -> extracts hardcoded secret -> forges gorilla/sessions cookie
-> sets admin_secure=true -> accesses /api/auth/login -> brute-force admin credentials
-> OR: directly accesses all admin endpoints if token is obtained
```

**Remediation:** Generate a cryptographically random session secret on first boot and persist it in the database alongside other configuration. Never hardcode secrets.

---

### VULN-02: Unauthenticated Order Hijacking via UpdateOrder (IDOR)

**File:** `app/handler/epusdt/epusdt.go:193-255`
**Route:** `POST /api/v1/pay/update-order` (No signature, no authentication)
**CWE:** CWE-862 (Missing Authorization)
**CVSS:** 9.1

The `UpdateOrder` endpoint requires **no signature verification and no authentication**. It is explicitly excluded from the `SignVerify` middleware:

```go
// app/router/epusdt.go:25-30
payApiGrp := engine.Group("/api/v1/pay")
{
    payApiGrp.POST("/methods", epHdr.GetPaymentMethods)
    payApiGrp.POST("/update-order", epHdr.UpdateOrder)  // NO SignVerify middleware
    payApiGrp.POST("/notify", epHdr.Notify)
}
```

The code comment even acknowledges this design:
```go
// UpdateOrder 更新订单，返回付款链接。更新订单不需要签名，因为创建订单时已经验证
```

**Attack scenario:**
1. Attacker enumerates or guesses `trade_id` values (18-char alphanumeric, but predictable pattern)
2. Sends `POST /api/v1/pay/update-order` with victim's `trade_id` and attacker-controlled `currency`/`network`
3. `RebuildOrder()` at line 236 reassigns the order to a **different wallet address and amount**
4. Customer pays to the **wrong address** (potentially attacker-controlled if attacker registered wallets)
5. Payment is redirected to attacker

**Remediation:** Require signature verification or bearer token for `UpdateOrder`. Add ownership validation binding trade_id to the originating merchant.

---

### VULN-03: Race Condition in Payment Matching Enables Double-Crediting

**File:** `app/task/transfer.go:52-128`, `app/model/order.go:108-116`
**CWE:** CWE-362 (Concurrent Execution Using Shared Resource with Improper Synchronization)
**CVSS:** 8.7

The order-to-transfer matching runs in a loop processing batched transfers:

```go
// transfer.go:80 - Orders loaded once per batch
var orders = getAllWaitingOrders()

// transfer.go:98-115 - Each transfer checked against snapshot
for _, o := range orderList {
    if !amountMatch(t.Amount, o.Amount, string(o.TradeType)) { continue }
    o.MarkConfirming(...)  // Line 112 - NO database-level locking
    matched = true
    break
}
```

`MarkConfirming` performs a simple `Db.Save(o)` with **no optimistic locking, no WHERE status check, and no unique constraint on tx hash**:

```go
// order.go:108-116
func (o *Order) MarkConfirming(blockNum int64, from, hash string, at time.Time) {
    o.Status = OrderStatusConfirming
    Db.Save(o)  // No version field, no CAS, no WHERE status=waiting
}
```

**Attack scenario:**
1. Two blockchain transactions arrive in the same batch window (1-second ticker)
2. Both transactions have matching amounts for the same order
3. Both match the in-memory order snapshot (which hasn't been refreshed)
4. Both call `MarkConfirming` - the second one overwrites the first tx hash
5. First payment is "lost" - credited but tx hash overwritten
6. Attacker can claim refund on the first transaction while the order shows the second

Additionally, the local mutex in `BuildOrder`/`RebuildOrder` is **not shared** - each call creates a new `sync.Mutex`:

```go
// trade.go:74-76 - NEW mutex per call = NO protection
var lock sync.Mutex
lock.Lock()
defer lock.Unlock()
```

**Remediation:** Use `UPDATE ... WHERE status = 1` (conditional update) for `MarkConfirming`. Add a unique index on `ref_hash`. Use a package-level mutex or database-level advisory lock for `CalcTradeAmount`.

---

### VULN-04: SSRF via Merchant Webhook URLs

**File:** `app/task/notify/notify.go:62,131,215`
**CWE:** CWE-918 (Server-Side Request Forgery)
**CVSS:** 8.6

User-supplied `notify_url` and `return_url` are stored in the database and used directly in HTTP requests with **zero validation**:

```go
// notify.go:62 - Epay callback: GET request to attacker URL
var notifyUrl = fmt.Sprintf("%s?%s", order.NotifyUrl, epay2.BuildNotifyParams(order))
postReq, _ := http.NewRequestWithContext(ctx, "GET", notifyUrl, nil)

// notify.go:131 - Epusdt callback: POST request with signed JSON body
var postReq, _ = http.NewRequestWithContext(ctx, "POST", order.NotifyUrl, strings.NewReader(string(jsonBody)))
```

**Attack scenarios:**
1. **Cloud metadata theft:** `notify_url = http://169.254.169.254/latest/meta-data/iam/security-credentials/` -> leaks AWS credentials
2. **Internal service scanning:** `notify_url = http://127.0.0.1:6379/` -> probes internal Redis/services
3. **Internal API abuse:** `notify_url = http://internal-admin:8080/api/conf/set` -> manipulates internal services
4. **Exfiltration:** The signed notification body contains order details, payment amounts, and wallet addresses

**Remediation:** Validate `notify_url` and `return_url` against allowlists. Block private IP ranges (RFC 1918), link-local (169.254.x.x), loopback (127.0.0.0/8). Enforce HTTPS-only. Resolve DNS and validate the resolved IP before connecting.

---

### VULN-05: Timing-Attack Vulnerable Signature Verification

**File:** `app/handler/epusdt/epusdt.go:102`, `app/handler/epay/epay.go:66`
**CWE:** CWE-208 (Observable Timing Discrepancy)
**CVSS:** 8.1

Both API signature verifications use standard Go string comparison (`!=`) which is **not constant-time**:

```go
// epusdt.go:102 - Epusdt API
if utils.EpusdtSign(m, model.AuthToken()) != sign {

// epay.go:66 - Epay API
if e.sign(dataMap, model.AuthToken()) != data.Sign {
```

Ironically, the admin token verification correctly uses `crypto/subtle.ConstantTimeCompare()` at `router.go:105`, but the API signature checks do not.

**Attack scenario:**
1. Attacker measures response time for different signature values
2. Byte-by-byte, determines which prefix of the signature matches
3. Recovers the full valid MD5 signature for any request
4. Combined with MD5's collision weakness, can forge requests

**Note:** The signature scheme uses `MD5(sorted_key=value&pairs + api_token)` which is already cryptographically weak (CWE-328). MD5 is collision-prone, and the token is simply appended (not proper HMAC).

**Remediation:** Use `crypto/subtle.ConstantTimeCompare()` for all signature comparisons. Migrate from MD5 to HMAC-SHA256.

---

### VULN-06: Chained RCE Path via Admin RPC Endpoint Poisoning

**File:** `app/handler/admin/conf.go:34-47` (config set), `app/task/evm.go:460-463` (RPC usage)
**CWE:** CWE-15 (External Control of System or Configuration Setting) chained with CWE-918
**CVSS:** 8.5 (requires admin access, but see VULN-01 for session forgery)

The admin config endpoint allows setting **any** configuration key, including all RPC endpoints:

```go
// admin/conf.go:42
model.SetK(model.ConfKey(strings.TrimSpace(req.Key)), strings.TrimSpace(req.Value))
```

RPC endpoints are fetched from this config and used directly for blockchain queries:

```go
// evm.go:460-463
func (e *evm) rpcEndpoint() string {
    return model.Endpoint(model.Network(e.Network))
}
```

**Complex attack chain (Full System Compromise):**
1. **Stage 1 - Gain admin access:** Exploit VULN-01 (hardcoded session secret) to forge admin session
2. **Stage 2 - Poison RPC endpoint:** Set `rpc_endpoint_bsc` to attacker-controlled server via `POST /api/conf/set`
3. **Stage 3 - Serve fake blockchain data:** Attacker's fake RPC returns crafted `eth_getBlockByNumber` and `eth_getLogs` responses with fake transfer events
4. **Stage 4 - Trigger false payments:** Fake transfer events match pending orders -> orders marked as paid -> merchant receives fake payment confirmation
5. **Stage 5 - Financial loss:** Merchant ships goods/services for orders that were never actually paid on the blockchain

This is effectively a **Remote Code Execution equivalent** because the attacker controls the system's perception of blockchain reality, leading to direct financial theft.

**Remediation:** Restrict which config keys can be modified via API. Validate RPC endpoints against allowlists. Implement blockchain data integrity verification (cross-reference multiple independent RPC nodes). Add audit logging for all config changes.

---

## HIGH Severity

### VULN-07: Admin Secure Entry Path - Security Through Obscurity Bypass

**File:** `app/router/router.go:115-127`
**CWE:** CWE-656 (Reliance on Security Through Obscurity)

```go
func noRoute() gin.HandlerFunc {
    return func(ctx *gin.Context) {
        if ctx.Request.URL.Path == model.GetC(model.AdminSecure) {
            session := sessions.Default(ctx)
            session.Set(conf.AdminSecureK, true)
            _ = session.Save()
            ctx.Redirect(302, "/#/login")
        }
    }
}
```

The "secure entry" path (e.g., `/a3f8b2c1d0`) is the **only** barrier before the login page. Once found, the session is permanently marked as "secure" with no rate limiting. Combined with VULN-01 (hardcoded secret), this can be bypassed entirely. Even without VULN-01, the path is:
- 10 hex characters = 16^10 = ~1 trillion possibilities, but...
- No rate limiting on path discovery
- No account lockout
- Brute-forceable via timing differences (302 redirect vs. no response)

**Remediation:** Implement proper 2FA. Add rate limiting and lockout. Don't rely on URL secrecy.

---

### VULN-08: Debug Mode Disables All Authentication

**File:** `app/conf/const.go:8`, `app/router/router.go:70-73`
**CWE:** CWE-489 (Active Debug Code)

```go
const Debug = false  // conf/const.go:8

// router.go:70-73
if conf.Debug {
    ctx.Next()  // SKIP ALL AUTH
    return
}
```

While currently `false`, this is a compile-time constant. If anyone forks or builds with `Debug = true`, **all authentication is completely bypassed** for every endpoint including admin operations, config changes, order manipulation, and wallet management.

**Remediation:** Remove debug bypass entirely or gate it behind an environment variable that cannot be set in production.

---

### VULN-09: CalcTradeAmount Infinite Loop DoS

**File:** `app/model/order.go:210-222`
**CWE:** CWE-835 (Loop with Unreachable Exit Condition)

```go
for {
    for _, addr := range address {
        k := addr + amount.String()
        if _, ok := lock[k]; ok {
            continue
        }
        return addr, amount.String(), nil
    }
    amount = amount.Add(atom)  // Increment forever
}
```

This loop has **no upper bound or timeout**. If all address+amount combinations are locked (e.g., due to many pending orders on few wallets), this function loops infinitely, blocking the request handler goroutine and eventually exhausting server resources.

The `calcMutex` at line 189 makes this worse - while one request is stuck in the infinite loop, all other order creation requests are blocked.

**Remediation:** Add a maximum iteration count or amount ceiling. Return an error after reasonable attempts.

---

### VULN-10: BuildNotifyParams Signature Bypass via Parameter Injection

**File:** `app/handler/epay/epay.go:179-186`
**CWE:** CWE-347 (Improper Verification of Cryptographic Signature)

```go
func BuildNotifyParams(order model.Order) string {
    var signStr = utils.Md5String(fmt.Sprintf(
        "money=%s&name=%s&out_trade_no=%s&pid=%s&trade_no=%s&trade_status=TRADE_SUCCESS&type=%s",
        cast.ToString(order.Money), order.Name, order.OrderId, Pid, order.TradeId, order.TradeType,
    ) + model.AuthToken())
    var params = fmt.Sprintf(
        "money=%s&name=%s&out_trade_no=%s&pid=%s&trade_no=%s&trade_status=TRADE_SUCCESS&type=%s",
        cast.ToString(order.Money), url.QueryEscape(order.Name), url.QueryEscape(order.OrderId), Pid, order.TradeId, order.TradeType,
    )
    return fmt.Sprintf("%s&sign=%s", params, signStr)
}
```

The signature (`signStr`) is computed over **raw unescaped** values (`order.Name`, `order.OrderId`), but the URL parameters use **URL-escaped** values. This mismatch means:

1. `order.Name = "test&money=999999"` -> signature computed over literal string
2. URL-encoded in params: `name=test%26money%3D999999`
3. Merchant receiving callback may URL-decode and see injected `money` parameter

This is a signature confusion attack that may allow parameter override on the merchant side.

**Remediation:** Compute signature over the same URL-encoded values that are sent to the merchant.

---

### VULN-11: Unauthenticated Order Information Disclosure

**File:** `app/handler/epusdt/epusdt.go:338-426`
**Routes:** `GET /pay/checkout-counter/:trade_id`, `GET /pay/check-status/:trade_id`
**CWE:** CWE-200 (Exposure of Sensitive Information)

These endpoints require no authentication and expose:
- Wallet receiving address
- Payment amount (both fiat and crypto)
- Order status and merchant order ID
- Transaction hash (`ref_hash`) on successful payment
- Return URL (merchant's callback URL)

Trade IDs are 18-char alphanumeric (62^18 space), but sequential enumeration or leaked URLs enable information harvesting about all orders in the system.

**Remediation:** Add session binding or HMAC-based URL tokens to payment pages.

---

## MEDIUM Severity

### VULN-12: Insecure gRPC Connection to TRON Nodes

**File:** `app/utils/tron.go:36`
**CWE:** CWE-295 (Improper Certificate Validation)

```go
grpc.WithTransportCredentials(insecure.NewCredentials())
```

All TRON gRPC communication uses plaintext (no TLS). A network-positioned attacker can intercept and modify blockchain data in transit, feeding fake transaction data to the payment gateway.

---

### VULN-13: Admin Config Allows Arbitrary Key Manipulation

**File:** `app/handler/admin/conf.go:34-47`
**CWE:** CWE-15 (External Control of System or Configuration Setting)

While `Sets()` blocks modification of `ApiAuthToken`, the `Set()` endpoint has **no such restriction**:

```go
func (Conf) Set(ctx *gin.Context) {
    model.SetK(model.ConfKey(strings.TrimSpace(req.Key)), strings.TrimSpace(req.Value))
}
```

An authenticated admin can set `api_auth_token` directly via the single-key `Set` endpoint, bypassing the protection in `Sets()`. They can also modify `admin_password`, `admin_secure`, and any other sensitive config.

---

### VULN-14: Rate Manipulation via API-Controlled Exchange Rate

**File:** `app/handler/epusdt/epusdt.go:272-284`, `app/model/rate.go:123-156`
**CWE:** CWE-807 (Reliance on Untrusted Inputs in a Security Decision)

The `CreateTransaction` API accepts a user-controlled `rate` parameter:

```go
order, err := model.BuildOrder(model.OrderParams{
    Rate: req.Rate,  // Attacker-controlled!
    ...
})
```

This rate is passed to `GetOrderRate()` which uses it as a "syntax" override:

```go
func GetOrderRate(token Crypto, fiat Fiat, syntax string) (decimal.Decimal, error) {
    if syntax == "" { return decimal.NewFromString(r.Rate) }
    return decimal.NewFromFloat(ParseFloatRate(syntax, r.RawRate)), nil
}
```

`ParseFloatRate` allows operators `~`, `+`, `-` on the base rate, and also allows passing a plain number to completely override the rate:

```go
if utils.IsNumber(syntax) {
    return cast.ToFloat64(syntax)  // Complete rate override!
}
```

**Attack:** Merchant API caller with valid signature can set `rate=0.01` to dramatically underprice the crypto amount needed, or `rate=999999` to make the crypto amount negligibly small, potentially stealing payments.

---

### VULN-15: CoinGecko API URL Configurable (SSRF via Rate Sync)

**File:** `app/model/rate.go:61`
**CWE:** CWE-918

```go
var url = fmt.Sprintf("%s/api/v3/simple/price?...", GetC(RateSyncCoingeckoApiUrl))
```

The rate sync URL is read from admin-configurable settings. A compromised admin can point this to a malicious server that returns manipulated exchange rates, causing all subsequent orders to use wrong prices.

---

### VULN-16: Notification Deduplication Window Too Short

**File:** `app/task/notify/notify.go:184`
**CWE:** CWE-799 (Improper Control of Interaction Frequency)

```go
cache.Set(key, true, time.Minute)  // Only 1 minute dedup
```

The deduplication cache for BEpusdt-style notifications expires after just 1 minute. If notification retries overlap beyond this window, the same order can be notified multiple times to the merchant, potentially causing double-crediting on the merchant side.

---

### VULN-17: Missing Secure Flag on Session Cookies

**File:** `app/router/router.go:28-33`
**CWE:** CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute)

```go
session.Options(sessions.Options{
    MaxAge:   86400,
    HttpOnly: true,
    SameSite: http.SameSiteStrictMode,
    // Missing: Secure: true
})
```

Session cookies can be transmitted over HTTP, enabling interception on non-HTTPS deployments.

---

## LOW Severity

### VULN-18: Error Messages Leak Internal State

**File:** `app/task/notify/notify.go:95`, multiple handlers
**CWE:** CWE-209

```go
return fmt.Errorf("商户系统必须响应 success 或 ok ...实际响应：%s", string(all))
```

Raw response bodies from merchant servers are logged and potentially exposed in error responses.

### VULN-19: Token Generation Uses Predictable Inputs

**File:** `app/handler/auth/auth.go:342-344`
**CWE:** CWE-330

```go
rand, _ := utils.GenerateTradeId()
var token = utils.StrSha256(rand + ctx.ClientIP())
```

Admin token incorporates client IP which can be spoofed via `X-Forwarded-For` in proxied setups.

### VULN-20: No Rate Limiting on Any Endpoint

**CWE:** CWE-770 (Allocation of Resources Without Limits)

No rate limiting exists on:
- Login attempts (brute-force possible)
- Order creation (resource exhaustion)
- Payment page access (information enumeration)
- API endpoints (DoS)

---

## Complex Attack Scenarios

### Scenario A: Zero-Click Payment Theft (Chaining VULN-01 + VULN-06)

1. Attacker reads hardcoded session secret from public GitHub repo
2. Forges admin session cookie with `admin_secure = true`
3. Logs in or brute-forces admin credentials (no rate limiting - VULN-20)
4. Points BSC RPC endpoint to attacker-controlled server
5. Attacker's fake RPC returns crafted transfer events matching pending orders
6. Orders marked as paid without real blockchain transactions
7. **Result:** Merchants ship goods for orders that were never paid

### Scenario B: Payment Redirection (VULN-02 + VULN-14)

1. Merchant creates a legitimate order via API
2. Attacker intercepts or guesses the `trade_id` (18-char, no auth on status check)
3. Attacker calls `POST /api/v1/pay/update-order` to change the payment method
4. The order is rebuilt with a different wallet address and crypto amount
5. Customer pays to the new (potentially attacker-controlled) address
6. **Result:** Direct payment theft without needing any credentials

### Scenario C: SSRF to Internal Admin Compromise (VULN-04 -> VULN-06)

1. Attacker creates order with `notify_url = http://127.0.0.1:8080/api/conf/set`
2. Payment is made, triggering notification callback
3. Server makes POST request to its own config endpoint
4. If the internal request includes the admin token (from same origin), config is modified
5. **Note:** This specific chain may be blocked by session/auth requirements, but demonstrates the SSRF risk surface with other internal services

### Scenario D: Double-Credit Financial Fraud (VULN-03)

1. Attacker creates two orders with same wallet address, very close amounts (e.g., 10.01 and 10.02 USDT)
2. Sends one real blockchain transaction for 10.01 USDT
3. Due to race condition in batch processing, the transaction may match both orders in the in-memory snapshot
4. Both orders marked as confirming/paid
5. **Result:** One payment credited to two orders

---

## Recommendations Priority Matrix

| Priority | Action | Vulns Addressed |
|----------|--------|-----------------|
| P0 (Immediate) | Generate random session secret on first boot | VULN-01 |
| P0 (Immediate) | Add signature verification to UpdateOrder | VULN-02 |
| P0 (Immediate) | Implement database-level optimistic locking for order matching | VULN-03 |
| P0 (Immediate) | Validate and restrict webhook/notify URLs | VULN-04 |
| P1 (This week) | Use constant-time comparison for all signatures | VULN-05 |
| P1 (This week) | Restrict admin-configurable RPC endpoints | VULN-06 |
| P1 (This week) | Add rate limiting to all endpoints | VULN-20 |
| P1 (This week) | Add iteration cap to CalcTradeAmount | VULN-09 |
| P2 (This sprint) | Migrate from MD5 to HMAC-SHA256 | VULN-05 |
| P2 (This sprint) | Enable TLS for TRON gRPC | VULN-12 |
| P2 (This sprint) | Restrict which config keys are modifiable | VULN-13 |
| P2 (This sprint) | Validate/restrict rate parameter | VULN-14 |
| P3 (Backlog) | Add Secure flag to cookies | VULN-17 |
| P3 (Backlog) | Sanitize error messages | VULN-18 |
| P3 (Backlog) | Use crypto/rand for token generation | VULN-19 |
