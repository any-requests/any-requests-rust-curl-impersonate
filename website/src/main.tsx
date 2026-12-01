import React from "react";
import ReactDOM from "react-dom/client";
import { ConfigProvider } from "antd";
import { App } from "./App";
import { LanguageProvider, useMessages } from "./i18n";
import { antdTheme } from "./theme/antd";
import "./styles/global.css";

// Ant Design's own strings (pagination, empty state, selects) follow the site
// language: without a locale the table pagination and inputs stay English on
// a Chinese page.
import zhCN from "antd/locale/zh_CN";
import enUS from "antd/locale/en_US";

function Frame() {
  const { lang } = useMessages();
  return (
    <ConfigProvider theme={antdTheme} locale={lang === "zh" ? zhCN : enUS}>
      <App />
    </ConfigProvider>
  );
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <LanguageProvider>
      <Frame />
    </LanguageProvider>
  </React.StrictMode>,
);
