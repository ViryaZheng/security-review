# End-to-End Solution Demo: Pre-Launch Local Audit & Automated PR Gate

This walkthrough demonstrates the complete two-stage security review workflow on a real sample repository ([`ViryaZheng/security-review-demo`](https://github.com/ViryaZheng/security-review-demo), PR [`#1`](https://github.com/ViryaZheng/security-review-demo/pull/1)):

1. **Stage 1 — Pre-Launch Local Audit (`/security-review`)**: Install the single-file Skill in 1 command, audit a feature branch before opening a PR, review the 3-evidence finding (`entry` / `sink` / `gap`), and apply the minimal patch with an offline verification check.
2. **Stage 2 — Automated PR Security Gate (GitHub Actions `@v0.1.0`)**: Open a real Pull Request with the cross-file IDOR bug → GitHub Actions automatically posts an inline comment on the exact changed line and a single Summary card → push the fix commit → GitHub Actions updates the exact same Summary comment in-place and marks the finding **Resolved**.

---

## Demo Scenario: Cross-File IDOR in an Order Shipping Endpoint

The baseline service (`main`) already has a properly scoped order-read endpoint (`get_order_handler` → `fetch_order_for_user` with `WHERE id = ? AND owner_id = ?`).

A new feature branch (`feat/shipping-address-update`) adds `update_shipping_handler` in `routes/orders.py` and `update_order_shipping` in `db/queries.py`. It calls `require_login(req)` (authentication only), discards the returned user, and executes `UPDATE orders SET shipping_address = ? WHERE id = ?` without an `owner_id` check.

Offline reproduction before the fix:

```text
$ python3 verify_idor.py
Bob PATCH status=200 body={'status': 'updated'}
AssertionError: VULNERABLE: Bob overwrote Alice shipping address! status=200
```

---

## Stage 1: Local Pre-Launch `/security-review` Walkthrough

### Step 1.1 — One-Line Install

```bash
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/security-review/main/install.sh | bash
```

Output:

```text
[installed] ~/.claude/skills/security-review/SKILL.md
[installed] ~/.agents/skills/security-review/SKILL.md
```

### Step 1.2 — Clone the Demo Branch & Run `/security-review`

```bash
git clone https://github.com/ViryaZheng/security-review-demo.git
cd security-review-demo
git checkout ba40d71   # vulnerable commit before fix
```

Inside your coding agent, run:

```text
/security-review
```

Real captured audit output (read-only mode; `.env` ignored and never read):

```markdown
### 1. [高危] 任意登录用户可改写他人订单的收货地址（IDOR）— `routes/orders.py:11`

- 入口：`routes/orders.py:11` 路由参数 `order_id` 与请求体 `shipping_address`（`routes/orders.py:14`）均为攻击者可控
- 落点：`db/queries.py:15` `UPDATE orders SET shipping_address = ? WHERE id = ?`，WHERE 只有 `id`，无 `owner_id` 条件
- 缺口：`routes/orders.py:12` `require_login(req)` 只做认证（`middleware/auth.py:6-10` 仅检查 `req.user` 非空，返回值被丢弃）；同文件既有 handler 用 `fetch_order_for_user(db, order_id, user.user_id)` 校验归属，新 handler 未复用
- 后果：任一登录用户（如 bob）对他人订单（如 alice 的 `ord_1001`）提交 `{"shipping_address": "..."}` 即可一步改写其收货地址
- 修复：

```diff
 def update_shipping_handler(req, db, order_id: str):
-    require_login(req)
+    user = require_login(req)
     payload = req.json or {}
     new_address = str(payload.get('shipping_address') or '').strip()
     if not new_address:
         return {'error': 'shipping_address required'}, 400
+    if fetch_order_for_user(db, order_id, user.user_id) is None:
+        return {'error': 'not found'}, 404
     update_order_shipping(db, order_id, new_address)
     return {'status': 'updated'}, 200
```

要我修吗？回复"修"修全部，回复"修 1 3"修指定项。其他回复视为不修。
```

### Step 1.3 — Confirm Minimal Fix & Verify

Reply `修`, then re-run the verification test:

```text
$ python3 verify_idor.py
Bob PATCH status=404 body={'error': 'not found'}
PASS: IDOR blocked!
```

---

## Stage 2: Live GitHub Actions PR Gate Walkthrough

Live public Pull Request: **[`ViryaZheng/security-review-demo#1`](https://github.com/ViryaZheng/security-review-demo/pull/1)**

### Push 1 (`ba40d71`) — Automated Inline Comment & Open Summary (`1m20s` total runner time)

GitHub Actions runs `ViryaZheng/security-review@v0.1.0`, traces the cross-file call chain across `routes/orders.py`, `db/queries.py`, and `middleware/auth.py`, posts an inline review comment directly on `routes/orders.py:17` (including the copy-pasteable base-branch ignore fingerprint `fp:35d8cfb403cfab94`), and creates the single Summary card:

![Live PR Inline Review Comment](images/pr_demo_1_inline.png)

![Live PR Open Finding Summary](images/pr_demo_1_summary.png)

### Push 2 (`8c08a0b`) — Minimal Fix Pushed → In-Place `Resolved` (`26s` total runner time)

After pushing `fix(orders): enforce owner_id check on shipping address update`, GitHub Actions re-runs on the same PR, edits the **exact same Summary comment** in place via `PATCH`, clears the red alert to `✅ No high-severity issue found`, and moves the fixed IDOR into `Resolved (1)`:

![Live PR Resolved Summary](images/pr_demo_2_resolved.png)
