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
  README,
  VERSION,
  features,
  cliExamples,
  fileLayout,
  protects,
  doesNot,
  internals,
  faqs,
} from './content.js'

function Header() {
  return (
    <header className="top">
      <div className="page top-inner">
        <a href="#" className="wordmark">
          <img src={icon} alt="" width="26" height="26" />
          Radlock
        </a>
        <nav>
          <a href="#use">Using it</a>
          <a href="#security">Security</a>
          <a href="#faq">FAQ</a>
          <a href={REPO}>GitHub</a>
        </nav>
      </div>
    </header>
  )
}

function Intro() {
  return (
    <section className="intro page">
      <div className="intro-text">
        <h1>A padlock for your files.</h1>
        <p className="lead">
          Password-protect files and folders on Windows, right from Explorer. Right-click and
          choose <b>Encrypt with Radlock</b>, and you get one{' '}
          <code>.radlock</code> file that only your password opens. Double-click it to get the
          original back.
        </p>
        <p className="lead-2">
          Everything happens on your PC. No account, no cloud, nothing sent anywhere.
        </p>
        <div className="get">
          <a className="download" href={LATEST}>
            Download Radlock {VERSION}
          </a>
          <span className="get-meta">
            Windows 10 &amp; 11 · free and open source (MIT)
          </span>
        </div>
      </div>
      <div className="stage">
        <img src={encryptShot} alt="The Radlock window for encrypting a folder called Photos" />
      </div>
    </section>
  )
}

function Features() {
  return (
    <section className="page block">
      <div className="split">
        <div className="split-head">
          <h2>What it does</h2>
          <p className="muted">
            Written in Rust, which rules out the memory bugs behind many security holes in C and
            C++ tools. Passwords and keys are wiped from memory as soon as they're done with.
          </p>
        </div>
        <dl className="features">
          {features.map(([term, desc]) => (
            <div key={term}>
              <dt>{term}</dt>
              <dd>{desc}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  )
}

function Usage() {
  return (
    <section className="page block" id="use">
      <h2>Using it</h2>

      <div className="step">
        <span className="num" aria-hidden="true">1</span>
        <div>
          <h3>Encrypt</h3>
          <p>
            Right-click a file or folder and choose <b>Encrypt with Radlock</b>. Type a
            password twice, tick any options and click <b>Encrypt</b>.{' '}
            <code>report.pdf</code> becomes <code>report.pdf.radlock</code> next to it, with
            its own icon.
          </p>
          <div className="icons">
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

      <div className="step">
        <span className="num" aria-hidden="true">2</span>
        <div>
          <h3>Decrypt</h3>
          <p>
            Double-click the <code>.radlock</code> file and enter the password (and keyfile, if
            you used one). The original comes back next to it. If a folder with that name
            already exists, Radlock uses <code>Photos (2)</code> rather than replacing it.
          </p>
        </div>
        <img className="shot" src={decryptShot} alt="The Radlock window for decrypting a file" />
      </div>

      <div className="step">
        <span className="num" aria-hidden="true">3</span>
        <div>
          <h3>Lock it again when you're done</h3>
          <p>
            A decrypted folder keeps its window open. When you've finished, click{' '}
            <b>Close and Encrypt</b>. If something like Word still has a file open, Radlock
            lists it and waits. Otherwise it re-encrypts with the same password, checks the
            result and deletes the plain folder.
          </p>
          <p className="muted small">
            Save your work first. Some editors, like Notepad and VS Code, don't keep files open,
            so Radlock can't see unsaved changes in them.
          </p>
        </div>
        <img
          className="shot"
          src={sessionShot}
          alt="The Radlock window for an unlocked folder, with Close and Encrypt and Open folder buttons"
        />
      </div>

      <p className="warning">
        <b>There's no password recovery.</b> If you forget it, nobody can open the file,
        including you. Keep it in a password manager.
      </p>
    </section>
  )
}

// Minimal highlighting for the PowerShell examples.
function Line({ text }) {
  if (text.startsWith('#')) return <span className="t-com">{text}</span>
  return text.split(/(\s+)/).map((tok, i) => {
    let cls
    if (i === 0 && tok === 'radlock') cls = 't-cmd'
    else if (i === 2) cls = 't-sub'
    else if (tok.startsWith('-')) cls = 't-flag'
    return cls ? <span key={i} className={cls}>{tok}</span> : tok
  })
}

function Cli() {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(cliExamples)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      // Clipboard unavailable (e.g. insecure context); the text is still selectable.
    }
  }
  return (
    <section className="page block">
      <div className="split">
        <div className="split-head">
          <h2>Command line</h2>
          <p className="muted">
            <code>radlock.exe</code> does the same things for scripts. It asks for the password
            at a hidden prompt and never takes it as an argument, so it can't end up in your
            shell history.
          </p>
        </div>
        <div className="term">
          <div className="term-bar">
            <span>PowerShell</span>
            <button onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
          </div>
          <pre>
            <code>
              {cliExamples.split('\n').map((l, i) => (
                <span key={i}>
                  <Line text={l} />
                  {'\n'}
                </span>
              ))}
            </code>
          </pre>
        </div>
      </div>
    </section>
  )
}

function FileDiagram() {
  return (
    <figure className="layout">
      <div className="layout-bar">
        {fileLayout.map((s) => (
          <div key={s.name} className={`seg seg-${s.kind}`} style={{ flexGrow: s.grow }}>
            <strong>{s.name}</strong>
            <span>{s.detail}</span>
          </div>
        ))}
      </div>
      <figcaption>
        Inside a <code>.radlock</code> file. Every chunk is authenticated on its own, with its
        position bound in, so cutting, reordering or editing any part is detected. The full
        byte layout is in the <a href={`${REPO}#file-format`}>README</a>.
      </figcaption>
    </figure>
  )
}

function Security() {
  return (
    <section className="page block" id="security">
      <h2>Security</h2>
      <FileDiagram />

      <div className="two">
        <div>
          <h3 className="yes">Protects against</h3>
          <ul>{protects.map((p) => <li key={p}>{p}</li>)}</ul>
        </div>
        <div>
          <h3 className="no">Doesn't protect against</h3>
          <ul>{doesNot.map((p) => <li key={p}>{p}</li>)}</ul>
        </div>
      </div>

      <table className="specs">
        <caption>Under the hood</caption>
        <tbody>
          {internals.map(([k, v]) => (
            <tr key={k}>
              <th scope="row">{k}</th>
              <td>{v}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <p className="muted small">
        Radlock uses well-reviewed libraries, but Radlock itself hasn't had an independent
        audit. For high-stakes use, consider an established tool such as{' '}
        <a href="https://github.com/FiloSottile/age">age</a>, and keep backups of anything
        important.
      </p>
    </section>
  )
}

function Faq() {
  return (
    <section className="page block" id="faq">
      <div className="split">
        <div className="split-head">
          <h2>FAQ</h2>
          <p className="muted">
            More in the <a href={README}>README</a>, or{' '}
            <a href={`${REPO}/issues`}>open an issue</a>.
          </p>
        </div>
        <div>
          {faqs.map((f) => (
            <details key={f.q}>
              <summary>{f.q}</summary>
              <p>{f.a}</p>
            </details>
          ))}
        </div>
      </div>
    </section>
  )
}

function Install() {
  return (
    <section className="band">
      <div className="page band-inner">
        <div>
          <h2>Install in a minute</h2>
          <ol>
            <li>
              Download <code>radlock-v{VERSION}-windows-x64.zip</code> from the latest release.
            </li>
            <li>Extract it.</li>
            <li>Run <code>radlock-gui.exe</code> and click <b>Install</b>.</li>
          </ol>
          <p className="band-note">
            Installs for your account only. To build it yourself you need Rust 1.85 or newer:
            see <a href={`${REPO}#build-from-source`}>Build from source</a>.
          </p>
        </div>
        <a className="download light" href={LATEST}>
          Download Radlock {VERSION}
        </a>
      </div>
    </section>
  )
}

export default function App() {
  return (
    <>
      <Header />
      <main>
        <Intro />
        <Features />
        <Usage />
        <Cli />
        <Security />
        <Faq />
        <Install />
      </main>
      <footer className="page foot">
        <span>Radlock {VERSION} · MIT © 2026 Chris Casella</span>
        <span>
          <a href={REPO}>GitHub</a> · <a href={`${REPO}/releases`}>Releases</a> ·{' '}
          <a href={`${REPO}/issues`}>Issues</a>
        </span>
      </footer>
    </>
  )
}
