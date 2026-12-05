# XSS-05：DOM Clobbering 遮蔽全局变量 + DOMPurify `cid:` 引号走私（EXPERT，Solved）

| 项 | 内容 |
|---|---|
| 靶场 | PortSwigger · Exploiting DOM clobbering to enable XSS |
| 实例 | `0a6f000b03f3575380a9a88d00130006.web-security-academy.net` |
| 目标 | clobber 一个变量，借它把 XSS 打出来（`alert()`） |
| 结果 | **Solved**（重载页面后 3 秒判分） |
| 手法 | 两个同名 `id=defaultAvatar` 的 `<a>` + `name=avatar` + `cid:` 协议里的 `&quot;` |

## 一、利用链（两条评论）

**评论 1（payload）**

```html
<a id=defaultAvatar><a id=defaultAvatar name=avatar href="cid:&quot;onerror=alert(1)//">
```

**评论 2（任意文本，触发重渲染）**

```
second comment to re-render the thread
```

评论 2 一提交，页面重新拉取评论列表，脚本重新执行 → `alert()` 弹出。

## 二、为什么成立

页面引用 `loadCommentsWithDomClobbering.js`，里面有这么一行：

```js
let defaultAvatar = window.defaultAvatar || {avatar: '/resources/images/avatarDefault.svg'}
```

三个条件凑齐就成了：

| 环节 | 机制 |
|---|---|
| 全局变量可被遮蔽 | `window.defaultAvatar` 会被同 `id` 的元素「顶掉」——这是 DOM clobbering 的前提 |
| 两个同 id 的 `<a>` | 形成 `HTMLCollection`（而非单个元素），集合才有属性可被继续覆盖 |
| `name=avatar` | 集合上的 `avatar` 指向第二个 `<a>`，于是 `defaultAvatar.avatar` 取到的是它的 `href` |
| `cid:` 协议 | DOMPurify 允许 `cid:`，而且**不会对它做 URL 编码**，`&quot;` 原样留下，运行时被解析成 `"` |
| 引号走私 | 页面随后拼出 `<img src=cid:"onerror=alert(1)//>`，引号截断属性，`onerror` 落地执行 |

一句话：**DOMPurify 拦住了 `javascript:` 和事件属性，但没拦住「能带引号的协议」**，而 DOM clobbering 把这段字符串塞进了 `src`。

## 三、证据

| 编号 | 内容 | 获取方式 |
|---|---|---|
| E1 | 评论写入成功 | `POST /post/comment` ×2 → 均 200 |
| E2 | 页面加载易受攻击脚本 | `/post?postId=1` 响应含 `loadCommentsWithDomClobbering` |
| E3 | 判分 | 重载后 3 秒首页 `is-solved` / `Congratulations`（`runs/_data/m13_home.html`） |

## 四、可迁移到真实目标

```
① 找危险赋值模式：window.X || {…}、var X = window.X || …、document.X || …
② 构造 clobber：
   单个属性      <a id=X name=avatar href=...>
   集合 + 属性   <a id=X><a id=X name=avatar href=...>   ← 两个同 id 才形成 HTMLCollection
   多层          <form id=X><input name=a><input name=b>
③ 净化器放行的协议要全试：cid: / tel: / mailto: / data:（部分配置）
   重点看哪个协议**不做 URL 编码** —— 引号、尖括号能原样进属性
④ 触发时机：stored 型要看页面何时重新渲染（本例：再发一条评论）
⑤ 浏览器：官方注明 Chrome 才行，Firefox 的 clobber 行为不同
```

## 五、教训

1. **`window.X || {默认值}` 是反模式**：只要页面里有同 id 元素，`window.X` 就变成元素（或 HTMLCollection），`||` 直接短路，默认值永远不生效。
2. **两个同 id 才是关键**：单个元素没法继续遮蔽 `.avatar`，必须凑成 HTMLCollection 再挂 `name`。
3. **清洗器要按协议看**：DOMPurify 对 `javascript:` 严，对 `cid:` 松；`cid:` 不编码引号，这就够走私 `onerror` 了。
4. **stored 型的触发靠重渲染**：第二条评论不是凑数，是让脚本拿着被污染的全局变量重新跑一遍。
