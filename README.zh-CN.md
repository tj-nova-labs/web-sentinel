<p align="center"><img src="docs/header.png" alt="web-sentinel" width="100%"></p>

<p align="center"><b>一份可审计的策略，统一管 AI 爬虫、恶意请求、刷量和安全头，在 Node、Next.js、Cloudflare Workers、Nginx 上判得一模一样。先观察、后拦截，每个判定都带原因码。</b></p>

<p align="center"><a href="https://github.com/tj-nova-labs/web-sentinel/actions/workflows/ci.yml"><img src="https://github.com/tj-nova-labs/web-sentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>

## 上手

```bash
npm install github:tj-nova-labs/web-sentinel
npx --no-install web-sentinel simulate        # 不起服务，直接看策略对几类请求怎么判
```

```js
import express from 'express';
import { createNodeMiddleware } from '@tj-nova-ltd/web-sentinel/node';

const app = express();
app.use(createNodeMiddleware({ mode: 'observe', ai: { posture: 'search-only' } }, { onAudit: (e) => console.log(e) }));
```

观察期什么都不拦，只记下「本来会拦」的请求和原因码；日志干净了再切 `enforce`（需要传入限速存储，见英文 README）。Node 20+，没有运行时依赖。

<p align="center"><img src="docs/demo.gif" alt="演示" width="100%"></p>

## 管什么
| 方面 | 行为 |
|---|---|
| AI 爬虫 | 四种姿态：只放搜索不放训练、只放验证过的、全放、全关；任何姿态下爬虫都进不了 /admin、/api 等敏感路径；User-Agent 只当声明，不当身份 |
| 请求卫生 | 坏 Host、危险方法、请求体大小、方法和类型白名单 |
| 启发式信号 | SQL、命令、XSS 注入，路径穿越，提示词注入；是第二道防线，不能代替参数化查询或 WAF |
| 浏览器安全 | 写请求校验来源；生成安全头（CSP 默认只报告） |
| 限速 | 公开路径和敏感路径分开的令牌桶，故障时按配置放行观察或直接关闭 |
| 审计 | 稳定的原因码，请求头和路径脱敏，客户端身份只存哈希，凭据永不落日志 |

## 适配
Node / Express、Next.js、Cloudflare Workers 三个运行时适配器判定一致；静态站、Nginx、Cloudflare 用 `npx --no-install web-sentinel generate policy.json out/` 生成配置。本地策略台 `npm start`，地址 http://127.0.0.1:8787。

## 许可
MIT。
