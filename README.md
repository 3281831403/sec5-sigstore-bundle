sec5-sigstore-bundle
====================

产物签名平台接入 Sigstore 之后，审计发现三类放行：一张主体写成后缀相似的证书混过了身份校验，一张并非来自受信签发者的证书被当作合法工作负载，以及一份透明日志包含证明的根哈希被改掉之后仍然通过。本仓库实现一套纯内存的 bundle 校验，bundle 可以是映射、JSON 文本或 UTF-8 字节：媒体类型必须逐字等于 `application/vnd.dev.sigstore.bundle+json;version=0.3`；验证材料包含一张签发证书（issuer、identity、notBefore、notAfter、extensions 与 chain）和一组透明日志条目（logIndex、treeSize、leaf、integratedTime、logId，以及 inclusionProof 的 rootHash 与 hashes）；消息段包含消息摘要 digest 与签名集合，每个签名有 keyid 与 sig。契约要求：证书的 issuer 必须与策略值逐字相等，并且先于身份判定；身份比较大小写不敏感，允许项要么是完整身份，要么是以 `*.` 开头的单段通配，通配只替换最左一段，`a.b.example.com` 与裸域都不算匹配，身份本身含通配字符一律拒绝；有效期左闭右开；扩展默认拒绝，只有既属于已知集合又被策略列出的扩展才允许；证书链从签发者向根排列，每一环的 issuer 必须等于下一环的 subject，最末环的 issuer 必须出现在信任锚列表里，链为空或断链都拒绝；签名集合中同一 keyid 不得出现两次，即使两条签名完全相同，所有 keyid 都必须存在于策略密钥表，每条签名必须等于以六行规范串（依次为 `sigstore=bundle`、`media=`、`issuer=`、`identity=`、`digest=`、`keyid=`，以换行连接）为输入的 HMAC-SHA256 小写十六进制；透明日志至少一条，logId 必须在策略允许列表内，integratedTime 必须落在证书有效期内且不晚于 now 加 clock_skew；包含证明的折叠方式是：叶哈希为 SHA256(0x00 后接叶内容)，节点哈希为 SHA256(0x01 后接左子与右子)，折叠时按当前索引的奇偶决定兄弟节点在左还是在右，折叠结果必须与 rootHash 逐字相等（十六进制比较大小写不敏感），logIndex 必须满足 0 ≤ logIndex < treeSize；各类十六进制字段接受大写输入。结论是含 ok、reason 以及校验日志时 root 的映射，reason 取值包括 issuer-mismatch、identity-mismatch、not-yet-valid、expired、extension-denied、broken-chain、untrusted-chain、no-signature、duplicate-signature、unknown-signer、bad-signature、no-tlog、unknown-log、bad-timestamp、timestamp-outside-validity、index-out-of-range、bad-proof、root-mismatch 与 ok。不变量：判定顺序固定为证书、签名集合、透明日志，先失败的原因优先返回；同一输入重复判定结果相同；批量校验的每个条目使用自己的策略与信任锚，不得共享；任何失败结论或解析异常都不得回显策略或 bundle 中的令牌内容。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |