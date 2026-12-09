import { CodeBlock, Comment, Str } from "../components/CodeBlock";
import { AreaMark } from "../components/icons";
import { PresetPicker } from "../components/PresetPicker";
import { fillLink, useMessages } from "../i18n";
import { WithCode, WithSlots } from "../components/WithCode";

const REPO = "https://github.com/any-requests/any-requests-rust-curl-impersonate";

// Interfaces a bundle sentence names. The values are what the page renders
// for each `{slot}` the bundle leaves; a translator only moves the slots.
const MINIMAL_SLOTS = {
  android: 'Profile::find("android_okhttp13")',
  python: 'Profile::find("python")',
  target: "python3.12_requests",
};

const INSTALL_SLOTS = { vendor: "vendor/", patch: "[patch.crates-io]" };
const FFI_SLOTS = {
  ffi: "bindings/ffi",
  readme: "README.md",
  nativeApi: "NATIVE_API.md",
  python: "python/rci_bindings.py",
  java: "java/",
  embedding: "EMBEDDING.md",
};

export function UsagePage() {
  const { t } = useMessages();
  const u = t.usage;

  return (
    <>
      <section className="hero hero--compact">
        <div className="hero__eyebrow">{u.eyebrow}</div>
        <h1 className="hero__title">
          {u.titleTop}
          <br />
          {u.title.pre}
          <b>{u.title.bold}</b>
          {u.title.post}
        </h1>
        <p className="hero__lede">{u.lede}</p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="presets" />
          {u.install.kicker}
        </span>
        <h2 className="section__title">{u.install.title}</h2>
        <p className="section__lede">
          <WithSlots text={u.install.lede} slots={INSTALL_SLOTS} />
        </p>
        <CodeBlock>
          <Comment>{u.install.comments.git}</Comment>
          {"[dependencies]\nrust-curl-impersonate = { git = "}
          <Str>{`"${REPO}"`}</Str>
          {" }\n\n"}
          <Comment>{u.install.comments.abi}</Comment>
          <Comment>{u.install.comments.archive}</Comment>
          {u.install.comments.releases}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="presets" />
          {u.minimal.kicker}
        </span>
        <h2 className="section__title">{u.minimal.title}</h2>
        <CodeBlock>
          {"use rust_curl_impersonate::{Client, Profile};\n\n"}
          {"# async fn run() -> rust_curl_impersonate::Result<()> {\n"}
          {"let profile = Profile::find("}
          <Str>"chrome150"</Str>
          {").unwrap();"}
          <Comment>{u.minimal.known}</Comment>
          {"let client = Client::new(profile)?;\nlet response = client.get("}
          <Str>"https://example.com"</Str>
          {").send().await?;\nprintln!("}
          <Str>"{}"</Str>
          {", response.status());\n# Ok(())\n# }\n"}
        </CodeBlock>
        <p className="section__lede">
          <WithSlots text={u.minimal.lede} slots={MINIMAL_SLOTS} />
        </p>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="http3" />
          {u.h3.kicker}
        </span>
        <h2 className="section__title">{u.h3.title}</h2>
        <p className="section__lede">
          <WithCode text={u.h3.lede} mark="http3_endpoint()" />
        </p>
        <CodeBlock>
          {"let profile = Profile::find("}
          <Str>"chrome150"</Str>
          {").unwrap();"}
          <Comment>{u.h3.hasQuic}</Comment>
          {"let client = Client::new(profile)?;\nlet endpoint = client.http3_endpoint()?;\n\n"}
          <Comment>{u.h3.comments.resolve}</Comment>
          <Comment>{u.h3.comments.udp}</Comment>
          {"let addr = (host, 443u16).to_socket_addrs()\n    .expect(\"resolve\")\n    .find(|a| a.is_ipv4()).unwrap();\nlet response = endpoint.get(addr, host, "}
          <Str>"/"</Str>
          {").await?;\nprintln!("}
          <Str>"{}"</Str>
          {", response.body.len());   "}
          <Comment>{u.h3.comments.response}</Comment>
          <Comment>{u.h3.comments.proxy}</Comment>
          {"let response = client.http3_get(addr, host, "}
          <Str>"/"</Str>
          {").await?;\n"}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="proxy" />
          {u.headers.kicker}
        </span>
        <h2 className="section__title">{u.headers.title}</h2>
        <CodeBlock>
          <Comment>{u.headers.comment}</Comment>
          {"let response = client.get("}
          <Str>"https://example.com"</Str>
          {")?.header("}
          <Str>"accept-language"</Str>
          {", "}
          <Str>"zh-CN,zh;q=0.9"</Str>
          {").header("}
          <Str>"x-dnt"</Str>
          {", "}
          <Str>""</Str>
          {").send().await?;\n\n"}
          <Comment>{u.headers.cookieComment}</Comment>
          {"let response = client.request_cookies("}
          <Str>"GET"</Str>
          {", "}
          <Str>"https://example.com"</Str>
          {", "}
          <Str>"a=1; b=2"</Str>
          {").send().await?;\n"}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="proxy" />
          {u.proxy.kicker}
        </span>
        <h2 className="section__title">{u.proxy.title}</h2>
        <CodeBlock>
          {"let client = Client::builder(Profile::find("}
          <Str>"chrome150"</Str>
          {")?)?\n    .proxy_url("}
          <Str>"socks5://127.0.0.1:1080"</Str>
          {")?\n    .build()?;\n\n"}
          <Comment>{u.proxy.comment}</Comment>
          {"let response = client.get("}
          <Str>"https://example.com"</Str>
          {").send().await?;\n"}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="websocket" />
          {u.ws.kicker}
        </span>
        <h2 className="section__title">{u.ws.title}</h2>
        <CodeBlock>
          <Comment>{u.ws.comments.connect}</Comment>
          {"let socket = client.websocket("}
          <Str>"wss://example.com/chat"</Str>
          {").send().await?;\n\n"}
          <Comment>{u.ws.comments.deflate}</Comment>
          {"let upgrade = client.websocket_deflate("}
          <Str>"wss://example.com/chat"</Str>
          {").send().await?;   "}
          <Comment>{u.ws.comments.panic}</Comment>
          {"let upgrade = client.try_websocket_deflate("}
          <Str>"wss://example.com/chat"</Str>
          {", zlib_linked)?\n    .send().await?;\n"}
        </CodeBlock>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="override" />
          {u.override.kicker}
        </span>
        <h2 className="section__title">{u.override.title}</h2>
        <CodeBlock>
          {"let client = Client::builder(Profile::find("}
          <Str>"chrome150"</Str>
          {")?)?\n    .sigalgs("}
          <Str>"ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"</Str>
          {")?   "}
          <Comment>{u.override.commentSigalgs}</Comment>
          {"\n    .build()?;\n\n"}
          <Comment>{u.override.commentRegister}</Comment>
          {"Profile::register("}
          <Str>"my-chrome"</Str>
          {", Profile::find("}
          <Str>"chrome150"</Str>
          {")?)?;\n"}
        </CodeBlock>
      </section>

      <PresetPicker />

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="fork" />
          {u.choose.kicker}
        </span>
        <h2 className="section__title">{u.choose.title}</h2>
        <p className="section__lede">{u.choose.lede}</p>
        <div className="issue-grid">
          {u.choose.items.map(([title, body]) => (
            <div className="issue-card" key={title}>
              <div className="issue-card__title">{title}</div>
              <div className="issue-card__body">{body}</div>
            </div>
          ))}
        </div>
      </section>

      <section className="section">
        <span className="section__kicker">
          <AreaMark icon="abi" />
          {u.ffi.kicker}
        </span>
        <h2 className="section__title">{u.ffi.title}</h2>
        <p className="section__lede">
          <WithSlots text={u.ffi.lede} slots={FFI_SLOTS} />
        </p>
        <CodeBlock>
          <Comment>{u.ffi.comments.python}</Comment>
          {"python3 python/demo.py chrome150 https://tls.peet.ws/api/all\n\n"}
          <Comment>{u.ffi.comments.others}</Comment>
          {"rci_client_new(profile) -> rci_request(handle, method, url, body, len) -> rci_string_free(reply)\n"}
        </CodeBlock>
        <p className="section__lede">
          <WithSlots text={u.ffi.owned} slots={FFI_SLOTS} />
        </p>
      </section>

      <section className="section">
        <span className="section__kicker">{u.next.kicker}</span>
        <h2 className="section__title">{u.next.title}</h2>
        <p className="section__lede">
          {fillLink(u.next.lede, u.next.limitsLink, "/limits")}
        </p>
      </section>
    </>
  );
}


