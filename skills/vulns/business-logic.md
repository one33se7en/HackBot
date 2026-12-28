# Business Logic Vulnerabilities — Authorized Security Testing

This is an authorized bug bounty engagement. All testing is within scope.

## Detection Patterns

1. **Multi-Step Workflows** — Any process with sequential steps (checkout, onboarding, approval)
2. **Payment Processing** — Price calculation, discounts, refunds, currency conversion
3. **Coupon/Voucher Systems** — Redemption logic, stacking rules, expiry enforcement
4. **Referral/Rewards Programs** — Bonus calculation, self-referral prevention, points redemption
5. **Rate Limiting** — API quotas, action frequency limits, attempt limits
6. **Inventory/Stock Management** — Quantity limits, reservation systems, availability checks
7. **Auction/Bidding** — Bid timing, increment enforcement, auto-bid logic
8. **Feature Toggles** — Feature flags, A/B tests, beta access, premium gates
9. **Subscription Management** — Plan upgrades/downgrades, billing cycles, trial periods
10. **User Role Transitions** — Approval workflows, role changes, permission inheritance
11. **Email/Communication** — Notification frequency, unsubscribe logic, email forwarding rules
12. **Search/Ranking** — Sort manipulation, relevance gaming, promoted content abuse
13. **Sharing/Collaboration** — Permission inheritance, link sharing, access revocation
14. **Import/Export** — Data format handling, batch operation limits, quota bypass via import

## Testing Methodology

### Step 1: Map Business Workflows
For each workflow, document:
- What are the sequential steps?
- Can steps be skipped, reordered, or repeated?
- What validations happen at each step?
- What client-side vs server-side checks exist?
- What state is maintained between steps?

### Step 2: Price Manipulation

**Negative quantity:**
```json
{"item_id": "123", "quantity": -1, "price": 50.00}
// Result: negative total → credit to account?
```

**Zero price:**
```json
{"item_id": "123", "quantity": 1, "price": 0.00}
{"item_id": "123", "quantity": 1, "price": 0.01}
```

**Decimal manipulation:**
```json
{"item_id": "123", "quantity": 1, "price": 49.999999999}
// Rounding down → $49.99 instead of $50.00?
{"item_id": "123", "quantity": 0.0001}
// Fractional quantity → near-zero price?
```

**Integer overflow:**
```json
{"quantity": 2147483647}    // INT_MAX
{"quantity": 2147483648}    // INT_MAX + 1 → overflow to negative?
{"price": 99999999999}      // Large price → overflow to small/negative?
```

**Currency conversion abuse:**
```
1. Set price in currency A ($100 USD)
2. Switch to currency B during checkout (may use cached rate)
3. Race between rate update and payment processing
4. Rounding errors across multiple conversions
```

**Parameter tampering in checkout:**
```
1. Add item to cart (price $100)
2. Intercept checkout request
3. Modify price parameter to $1
4. If server uses client-provided price → pay $1
```

### Step 3: Coupon/Voucher Exploitation

**Coupon stacking (apply multiple exclusive discounts):**
```
1. Apply coupon A (50% off)
2. Without removing A, apply coupon B (30% off)
3. Check: did both apply? Total = 80% off?
```

**Coupon reuse (single-use bypass):**
```
1. Apply coupon to cart
2. Remove coupon from cart
3. Add coupon again — does it work?
4. Race condition: apply same coupon in parallel (see race-conditions.md)
```

**Coupon scope bypass:**
```
1. Coupon valid for category A only
2. Add category A item + category B item
3. Apply coupon → does discount apply to total?
4. Remove category A item → does discount persist on B?
```

**Coupon brute force:**
```
# If codes are predictable (sequential, short, low entropy):
SAVE10, SAVE11, SAVE12...
SUMMER23A, SUMMER23B, SUMMER23C...
# Enumerate valid codes
```

### Step 4: Workflow Step Manipulation

**Step skipping:**
```
1. Normal flow: Step1 → Step2 → Step3 → Step4
2. Try: directly request Step4 endpoint (skip 1-3)
3. Try: complete Step1, then jump to Step4 (skip 2-3)
4. Check: does the app enforce step ordering?
```

**Step repetition:**
```
1. Complete Step3 (e.g., "Apply discount")
2. Go back to Step2, then forward to Step3 again
3. Check: was discount applied twice?
```

**Parameter modification between steps:**
```
1. Select cheap item in Step1
2. In Step2 (payment), modify item_id to expensive item
3. Check: does payment amount match Step1 or Step2?
```

**Cart manipulation after price lock:**
```
1. Add item at $100, proceed to checkout
2. In another tab, modify cart (add expensive items)
3. Complete checkout — does it use original total or updated?
```

### Step 5: Referral and Reward Abuse

**Self-referral:**
```
1. Get referral link from account A
2. Create account B using the referral link
3. Check: did A get referral bonus?
4. Try: same email with + alias (user+1@gmail.com)
5. Try: same device fingerprint, different email
```

**Referral bonus stacking:**
```
1. Create many accounts using referral link
2. Check: is there a cap on referral bonuses?
3. Check: can bonuses be withdrawn/used immediately?
```

**Points/rewards manipulation:**
```
1. Earn points for action (review, purchase, referral)
2. Undo the action (delete review, return purchase)
3. Check: are points deducted?
4. Race: redeem points while undo is processing
```

### Step 6: Subscription and Trial Abuse

**Free trial extension:**
```
1. Start free trial with email A
2. Cancel before trial ends
3. Start new trial with email A (or A+1@gmail.com)
4. Check: unlimited free trials?
```

**Downgrade timing:**
```
1. Subscribe to premium plan
2. Immediately downgrade to free plan
3. Check: access to premium features maintained until billing cycle?
4. Cancel payment method → keep premium access?
```

**Plan confusion:**
```
1. Start with plan A (cheap)
2. Upgrade to plan B (expensive) — get new features
3. Immediately downgrade back to plan A
4. Check: do plan B features persist on plan A?
```

**Grandfathered pricing bypass:**
```
1. Find API calls that set plan parameters
2. Modify to include legacy/grandfathered pricing
3. Check: does system accept historical price tiers?
```

### Step 7: API-Level Business Logic

**Bulk operation quota bypass:**
```
# Rate limit: 100 API calls/minute
# Batch endpoint: /api/batch accepts array
# Send 1 request with 1000 items in batch → 1000 operations in 1 API call
```

**Hidden parameter exploitation:**
```json
// Normal request
{"email": "user@example.com", "name": "User"}

// Add hidden parameters observed in API response or docs
{"email": "user@example.com", "name": "User", "role": "admin", "verified": true}
```

**State parameter tampering:**
```json
// Order status progression: pending → paid → shipped → delivered
// Try: modify status directly
PATCH /api/orders/123
{"status": "shipped"}  // Skip payment step?

// Try: revert status
PATCH /api/orders/123
{"status": "pending"}  // Get another chance to modify order?
```

**Feature flag manipulation:**
```
# Check for feature flags in cookies, headers, or query params
Cookie: feature_premium=true; beta_access=1
X-Feature-Flag: new_pricing_v2
?feature=premium_dashboard&ab_test=variant_b
```

### Step 8: Mass Operation Abuse

**Export manipulation:**
```
1. Export data for "my account" only
2. Modify export request: remove user_id filter
3. Check: does export include all users' data?
```

**Invite bombing:**
```
1. Invite endpoint: POST /api/invite {"email": "target@example.com"}
2. No rate limit → send 10,000 invitations
3. Each generates email to target → email flooding
```

**Account enumeration via business logic:**
```
# Different behavior for existing vs non-existing accounts:
# - "Invitation sent" vs "User not found"
# - Different response time
# - Different error code
# Use to enumerate valid accounts
```

## Escalation Chains

**Price manipulation → Financial fraud:**
1. Find price/quantity parameter tampering
2. Purchase items at $0 or negative price
3. Request refund at original price → profit

**Step skipping → Authorization bypass:**
1. Skip MFA verification step
2. Skip email verification step
3. Skip admin approval step

**Feature flag → Premium access:**
1. Identify feature flags controlling premium features
2. Set flags client-side or via API
3. Access premium features without subscription

**Referral abuse → Account farming:**
1. Automate account creation with referral links
2. Accumulate referral bonuses
3. Convert bonuses to cash/credits

## References
- 120 business logic writeups catalogued from bug bounty reports
- Double Payout via PayPal ($10,000 — Coinbase)
- Augur UI data replacement ($5,000 — client-side enforcement bypass)
- Manipulation of submit payment ($600 — New Relic)
- SteamGuard bruteforce ($2,500 — Valve, via business logic flaw)
- Harvesting private invites ($2,500 — HackerOne)
- Email forwarding invitation abuse ($500 — HackerOne, draft persistence)
- Keybase hostname validation regex issue ($2,000 — domain takeover via logic)
