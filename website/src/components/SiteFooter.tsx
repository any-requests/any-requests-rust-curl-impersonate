import { Link } from "react-router-dom";
import { useMessages } from "../i18n";

// The page frame ends in a footer: where the code is, where the evidence is,
// and the licence. Three columns rather than one line, because the repository
// and the docs are separate destinations rather than navigation links.

const REPO = "https://github.com/any-requests/any-requests-rust-curl-impersonate";

export function SiteFooter() {
  const { t } = useMessages();
  const f = t.footer;

  return (
    <footer className="site-footer">
      <div className="site-footer__inner">
        <div className="site-footer__col">
          <span className="site-footer__title">any-requests-rust-curl-impersonate</span>
          <span className="site-footer__text">{f.blurb}</span>
          <a className="site-footer__link" href={REPO} target="_blank" rel="noreferrer noopener">
            {f.source}
          </a>
        </div>
        <div className="site-footer__col">
          <span className="site-footer__title">{f.site}</span>
          <Link className="site-footer__link" to="/clients">
            {f.clients}
          </Link>
          <Link className="site-footer__link" to="/library">
            {f.library}
          </Link>
          <Link className="site-footer__link" to="/evidence">
            {f.evidence}
          </Link>
          <Link className="site-footer__link" to="/limits">
            {f.limits}
          </Link>
        </div>
        <div className="site-footer__col">
          <span className="site-footer__title">{f.evidenceTitle}</span>
          <a
            className="site-footer__link"
            href={`${REPO}/tree/main/tools/capture/raw`}
            target="_blank"
            rel="noreferrer noopener"
          >
            {f.captures}
          </a>
          <a
            className="site-footer__link"
            href={`${REPO}/blob/main/src/fingerprint/builtin.json`}
            target="_blank"
            rel="noreferrer noopener"
          >
            {f.builtin}
          </a>
          <a
            className="site-footer__link"
            href={`${REPO}/blob/main/docs/audits/reference-coverage.md`}
            target="_blank"
            rel="noreferrer noopener"
          >
            {f.coverage}
          </a>
        </div>
      </div>
    </footer>
  );
}
