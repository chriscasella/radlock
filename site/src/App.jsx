import { useState } from 'react'
import icon from '../../assets/icon.png'
import fileIcon from '../../assets/radlock-file-128.png'
import folderIcon from '../../assets/radlock-folder-128.png'
import encryptShot from '../../assets/screenshot-encrypt.png'
import decryptShot from '../../assets/screenshot-decrypt.png'
import sessionShot from '../../assets/screenshot-decrypted-folder.png'
import {
  REPO,
  LATEST,
  rustReasons,
  features,
  steps,
  cliExamples,
  protects,
  doesNot,
  internals,
  faqs,
} from './content.js'

const shots = { encrypt: encryptShot, decrypt: decryptShot, session: sessionShot }

function Nav() {
  return (
    <header className="nav">
      <div className="wrap nav-inner">
        <a href="#top" className="brand">
          <img src={icon} alt="" width="28" height="28" />
          Radlock
        </a>
        <nav className="nav-links">
          <a href="#features">Features</a>
          <a href="#how">How it works</a>
          <a href="#security">Security</a>
          <a href="#faq">FAQ</a>
          <a href={REPO} className="nav-gh">GitHub</a>
        </nav>
      </div>
    </header>
  )
}

function Hero() {
  return (
    <section className="hero" id="top">
      <div className="wrap hero-inner">
        <div className="hero-copy">
          <p className="eyebrow">Windows 10 &amp; 11 · Free &amp; open source</p>
          <h1>
            A padlock for <span className="grad">your files.</span>
          </h1>
          <p className="lede">
            Password-protect files and folders right from Explorer. Right-click to encrypt,
            double-click to decrypt. Local only: no accounts, no cloud, no telemetry.
          </p>
          <div className="cta">
            <a className="btn btn-primary" href={LATEST}>
              Download for Windows
            </a>
            <a className="btn btn-ghost" href={REPO}>
              View source
            </a>
          </div>
          <p className="fine">XChaCha20-Poly1305 · Argon2id · Written in Rust · MIT licensed</p>
        </div>
        <div className="hero-art">
          <div className="glow" />
          <img className="hero-shot" src={encryptShot} alt="The Radlock Encrypt window" />
          <div className="file-chips">
            <figure>
              <img src={fileIcon} alt="" width="56" height="56" />
              <figcaption>report.pdf.radlock</figcaption>
            </figure>
            <figure>
              <img src={folderIcon} alt="" width="56" height="56" />
              <figcaption>Photos.radlock</figcaption>
            </figure>
          </div>
        </div>
      </div>
    </section>
  )
}

function WhyRust() {
  return (
    <section className="section band">
      <div className="wrap">
        <h2>
          Why "Radlock"? <span className="muted">Rust + padlock.</span>
        </h2>
        <p className="section-lede">
          Rust isn't just an implementation detail. It's a big part of why Radlock can be
          trusted with your files.
        </p>
        <div className="grid grid-4">
          {rustReasons.map((r) => (
            <div className="card" key={r.title}>
              <h3>{r.title}</h3>
              <p>{r.body}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}

function Features() {
  return (
    <section className="section" id="features">
      <div className="wrap">
        <h2>Everything you need, nothing you don't</h2>
        <div className="grid grid-3">
          {features.map((f) => (
            <div className="card feature" key={f.title}>
              <span className="feature-icon" aria-hidden="true">{f.icon}</span>
              <h3>{f.title}</h3>
              <p>{f.body}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}

function HowItWorks() {
  const [active, setActive] = useState(0)
  const step = steps[active]
  return (
    <section className="section band" id="how">
      <div className="wrap">
        <h2>How it works</h2>
        <div className="how">
          <ol className="how-steps">
            {steps.map((s, i) => (
              <li key={s.title}>
                <button
                  className={i === active ? 'how-step active' : 'how-step'}
                  onClick={() => setActive(i)}
                  aria-pressed={i === active}
                >
                  <span className="how-num">{i + 1}</span>
                  <span>
                    <strong>{s.title}</strong>
                    <span className="how-body">{s.body}</span>
                  </span>
                </button>
              </li>
            ))}
          </ol>
          <div className="how-shot">
            <img key={step.image} src={shots[step.image]} alt={step.alt} />
          </div>
        </div>
        <p className="callout">
          ⚠️ <strong>There is no password recovery.</strong> If you forget the password, nobody
          can recover the data, including you. Use a password manager.
        </p>
      </div>
    </section>
  )
}

function Cli() {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(cliExamples)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      // Clipboard can be unavailable (e.g. insecure context); the text is still selectable.
    }
  }
  return (
    <section className="section" id="cli">
      <div className="wrap cli">
        <div>
          <h2>Prefer the terminal?</h2>
          <p className="section-lede">
            The command-line tool does everything the window does, for scripting and power
            users. It always asks for the password at a hidden prompt and never accepts it as
            an argument, so it can't leak into your shell history.
          </p>
          <p className="muted">
            Run <code>radlock --help</code> for every option.
          </p>
        </div>
        <div className="code">
          <div className="code-bar">
            <span className="dots"><i /><i /><i /></span>
            <span>PowerShell</span>
            <button onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
          </div>
          <pre>
            <code>{cliExamples}</code>
          </pre>
        </div>
      </div>
    </section>
  )
}

function Security() {
  return (
    <section className="section band" id="security">
      <div className="wrap">
        <h2>Security, honestly</h2>
        <div className="grid grid-2">
          <div className="card">
            <h3 className="ok">What Radlock protects against</h3>
            <ul className="list list-ok">
              {protects.map((p) => <li key={p}>{p}</li>)}
            </ul>
          </div>
          <div className="card">
            <h3 className="warn">What it does not protect against</h3>
            <ul className="list list-warn">
              {doesNot.map((p) => <li key={p}>{p}</li>)}
            </ul>
          </div>
        </div>
        <h3 className="sub">Under the hood</h3>
        <dl className="specs">
          {internals.map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
        <p className="disclaimer">
          Radlock is built on well-established, audited Rust cryptography libraries, but Radlock
          itself has <strong>not</strong> been independently audited. For high-stakes use,
          consider an established tool such as <a href="https://github.com/FiloSottile/age">age</a>.
          Always keep backups of anything important. The full file format is documented in
          the <a href={`${REPO}#file-format`}>README</a>.
        </p>
      </div>
    </section>
  )
}

function Faq() {
  return (
    <section className="section" id="faq">
      <div className="wrap narrow">
        <h2>Questions</h2>
        {faqs.map((f) => (
          <details key={f.q} className="faq">
            <summary>{f.q}</summary>
            <p>{f.a}</p>
          </details>
        ))}
      </div>
    </section>
  )
}

function Install() {
  return (
    <section className="section install">
      <div className="wrap narrow center">
        <img src={icon} alt="" width="72" height="72" />
        <h2>Lock something up in a minute</h2>
        <ol className="install-steps">
          <li>Download <code>radlock-vX.Y.Z-windows-x64.zip</code> from the latest release.</li>
          <li>Extract it.</li>
          <li>Double-click <strong>radlock-gui.exe</strong> and click <strong>Install</strong>.</li>
        </ol>
        <p className="muted">
          Installs for your account only. Prefer to build it yourself? Run{' '}
          <code>cargo build --release</code>, see the{' '}
          <a href={`${REPO}#build-from-source`}>build guide</a>.
        </p>
        <a className="btn btn-primary" href={LATEST}>
          Get the latest release
        </a>
      </div>
    </section>
  )
}

function Footer() {
  return (
    <footer className="footer">
      <div className="wrap footer-inner">
        <span>MIT © 2026 Chris Casella</span>
        <span>
          <a href={REPO}>GitHub</a> · <a href={`${REPO}/releases`}>Releases</a> ·{' '}
          <a href={`${REPO}/issues`}>Issues</a>
        </span>
      </div>
    </footer>
  )
}

export default function App() {
  return (
    <>
      <Nav />
      <main>
        <Hero />
        <WhyRust />
        <Features />
        <HowItWorks />
        <Cli />
        <Security />
        <Faq />
        <Install />
      </main>
      <Footer />
    </>
  )
}
