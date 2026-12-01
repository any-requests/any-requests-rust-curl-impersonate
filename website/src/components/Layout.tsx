import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { MenuOutlined } from "@ant-design/icons";
import { GitHubBadge } from "./GitHubBadge";
import { ClientMenu, FamilyNavList } from "./ClientMenu";
import { SiteFooter } from "./SiteFooter";
import { LanguageSwitch } from "./LanguageSwitch";
import { useMessages } from "../i18n";

// Shared page frame: the header, the page body. Each page supplies its own
// sections.

function NavLinks() {
  const { t } = useMessages();
  const nav = t.layout.nav;
  return [
    { to: "/problem", label: nav.problem },
    { to: "/library", label: nav.library },
    { to: "/usage", label: nav.usage },
    { to: "/evidence", label: nav.evidence },
    { to: "/verification", label: nav.verification },
    { to: "/limits", label: nav.limits },
  ];
}

// Under 1000px the wordmark, the links and the badge no longer fit on one line
// (the badge alone is ~270px, and a star count widens it), so the header keeps
// the wordmark, the badge, the language control and one button: a sheet
// listing the same links, one line each.

function MobileSheet() {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const location = useLocation();
  const { t } = useMessages();
  const nav = NavLinks();

  // A navigation is also a dismissal.
  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!open) return;

    function onPointerDown(event: PointerEvent) {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false);
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") setOpen(false);
    }

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  return (
    <div className="mobile-nav" ref={rootRef}>
      <button
        type="button"
        className="mobile-nav__trigger"
        aria-expanded={open}
        aria-controls="mobile-nav-sheet"
        aria-label={t.layout.openNav}
        onClick={() => setOpen((value) => !value)}
      >
        <MenuOutlined />
      </button>
      {open ? (
        <div className="mobile-nav__sheet" id="mobile-nav-sheet">
          <span className="mobile-nav__group">{t.layout.clients}</span>
          <FamilyNavList />
          <span className="mobile-nav__group">{t.layout.groups.pages}</span>
          {nav.map((item) => (
            <Link
              key={item.to}
              to={item.to}
              className={`mobile-nav__link${location.pathname === item.to ? " is-current" : ""}`}
            >
              {item.label}
            </Link>
          ))}
          <Link
            to="/clients"
            className={`mobile-nav__link${location.pathname === "/clients" ? " is-current" : ""}`}
          >
            {t.layout.allClients}
          </Link>
        </div>
      ) : null}
    </div>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const location = useLocation();
  const nav = NavLinks();

  return (
    <>
      <header className="site-header">
        <div className="site-header__inner">
          <Link to="/" className="wordmark" style={{ textDecoration: "none" }}>
            <span className="wordmark__dot" />
            <span className="wordmark__name">rust-curl-impersonate</span>
          </Link>
          <nav className="site-header__links">
            <ClientMenu />
            {nav.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                className={location.pathname === item.to ? "is-active" : undefined}
              >
                {item.label}
              </Link>
            ))}
          </nav>
          <LanguageSwitch />
          <GitHubBadge />
          <MobileSheet />
        </div>
      </header>
      <div className="page">{children}</div>
      <SiteFooter />
    </>
  );
}
