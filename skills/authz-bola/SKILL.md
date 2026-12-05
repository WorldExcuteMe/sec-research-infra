---
id: authz-bola
wstg: [WSTG-ATHZ-04, WSTG-ATHZ-02]
asvs: [V4.1.3]
classes: [bola]
oracle: [oracle:bola]
when_to_use: 端点带对象标识（id/uuid/slug/tenant），且已有两个同角色账号
inputs: [endpoint, own_object_id, other_object_id, auth_a, auth_b]
kill_budget: 12 请求
---

# BOLA / IDOR

## 步骤

1. 用账号 A 请求自己的对象，记录**基线响应**（字段集合、状态码）。
2. 只把对象标识换成 B 的，其余 header/cookie/token **完全不动**。
3. 判据：返回 200 且含**属于 B 的字段**（邮箱、订单号、文件名、地址）。
4. 只取 1 条即停，不做枚举；报告写明 `Stopped after 1 record`。
5. 403/404 时试旁路：`?user_id=`、`X-User-Id`、`tenant`、`/users/me/../other`、GraphQL `node(id:)`。

## 判据（verdict）

- 成立：跨账号字段出现，且能用"公开数据"排除。
- 不成立：403/404/空体；或返回的字段本就公开。

## 证据

必须归档：A 的请求、B 的请求、B 的响应（含被测字段）、两账号的归属证明。

## 误报陷阱

- 对象 id 是自增，但服务端按当前用户过滤（返回 404）。
- 返回 200 但 body 为空 / 统一错误页。

## 参考

- WSTG-ATHZ-04；ASVS V4.1.3
