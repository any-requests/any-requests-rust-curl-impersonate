# 官网

any-requests-rust-curl-impersonate 的介绍页面：TypeScript + React + Ant Design，
配色与排版参考 Claude Code 的文档站（暖米色纸感背景、衬线标题、单一橙色强调）。

```bash
npm ci          # 安装依赖
npm run dev     # 本地开发
npm run build   # 产出 dist/
npm run preview # 预览 dist/
```

## 数据来源

`src/data/records.json` 由 `scripts/sync-library.mjs` 从仓库的
`src/fingerprint/builtin.json` 与 `tools/capture/raw/` 生成，所以页面上
显示的记录、版本与 JA4 就是库实际提供的内容。改过指纹库后重新运行：

```bash
node scripts/sync-library.mjs
```

## 多语言

站点支持简体中文与 English，全部文案由 `src/i18n/` 提供：

- `zh.ts` 是文案的唯一来源，`en.ts` 按它的类型逐个翻译（少一个键就编译失败）。
  页面里不写死任何文案，只从 `useMessages()` 取；带数字的句子用 `{name}`
  占位符加 `fmt()`，语言之间可以调换语序。
- 语言选择顺序：`localStorage["any-requests-rust-curl-impersonate.lang"]` → 浏览器的
  `navigator.languages` 首个语言（`zh*` 为中文，其余英文）→ 中文。
  手动切换后写入 `localStorage`，以后一律以此为准。
- 页头的语言按钮在 `src/components/LanguageSwitch.tsx`；`document.lang`、
  标题、描述与 Ant Design 的组件文案（分页、空状态）都跟随当前语言。
- 新增文案：先在 `zh.ts` 里加，编译会提示 `en.ts` 缺哪一项。

## 部署

`main` 分支推送 `website/` 的改动时，`.github/workflows/pages.yml` 会重新
生成数据、构建并发布到 GitHub Pages。仓库设置里把 Pages 的来源选为
GitHub Actions 即可，地址是 `https://any-requests.github.io/any-requests-rust-curl-impersonate/`；
`vite.config.ts` 的 `base` 与这个路径对应。
