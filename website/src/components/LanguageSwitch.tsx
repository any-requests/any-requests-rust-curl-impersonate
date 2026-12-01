import { Dropdown } from "antd";
import { CheckOutlined, GlobalOutlined } from "@ant-design/icons";
import { useLanguage } from "../i18n";
import type { Lang } from "../i18n";

// The header's language control: a globe and the current language's short
// label, opening a two-item menu. A deliberate pick is stored and wins over
// the browser's language from then on (see src/i18n).

export function LanguageSwitch() {
  const { bundle, setLang } = useLanguage();
  const t = bundle.t;
  const items = (["zh", "en"] as const).map((value: Lang) => ({
    key: value,
    label: (
      <span className="lang-switch__item">
        <span className={value === "zh" ? "lang-switch__primary" : undefined}>
          {value === "zh" ? t.lang.zh : t.lang.en}
        </span>
        {value === bundle.lang ? <CheckOutlined className="lang-switch__check" /> : null}
      </span>
    ),
  }));

  return (
    <Dropdown
      menu={{ items, onClick: ({ key }) => setLang(key as Lang) }}
      trigger={["click"]}
      placement="bottomRight"
    >
      <button
        type="button"
        className="lang-switch"
        aria-label={t.lang.switchTo}
        title={t.lang.switchTo}
      >
        <GlobalOutlined />
        <span className="lang-switch__label">
          {bundle.lang === "zh" ? t.lang.shortZh : t.lang.shortEn}
        </span>
      </button>
    </Dropdown>
  );
}
