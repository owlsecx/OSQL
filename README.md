<h1 align="center">🦉 OSQL</h1>

<p align="center"><b>SQL Injection Scanner</b><br/>
GET · POST · Headers · Error-based · Boolean-blind · Time-based · Batch</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.7%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.1-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSQL/releases/tag/v1.0.1"><b>⬇️ Download v1.0.1</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OSQL is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OSQL is a command-line SQL injection scanner for authorised security testing.
It tests GET parameters, HTML forms and HTTP headers for error-based,
boolean-blind and time-based SQL injection, fingerprints the backend database
from its error messages, flags common WAFs, and can scan many targets from a
file. Results print to the terminal and can be saved as JSON. It runs as an
interactive menu, or non-interactively from the command line for scripts.

---

## 💭 Why I built this

On web engagements I kept wanting a small, self-contained scanner I could drop
onto a box and point at a single parameter, a login form or a header, without
pulling in a heavy framework first. I wanted the error-based, boolean and
time-based checks in one place, with a clear report at the end. That is OSQL.

— Khaled.s.Haddad

---

## ✨ Features

- **GET parameter** scanning, one parameter at a time
- **Form** scanning — finds forms on a page and tests their fields over POST
- **HTTP header** injection — X-Forwarded-For, Referer, User-Agent and more
- **Error-based** detection with database fingerprinting (MySQL, MSSQL,
  Oracle, PostgreSQL, SQLite, DB2, Sybase, Informix, Firebird)
- **Boolean-blind** detection by comparing true/false responses
- **Time-based** blind detection with a configurable delay threshold
- **Batch** scanning of many target URLs from a file
- WAF fingerprinting from response headers and body
- Session cookie support and HTTP/HTTPS proxy routing
- Configurable request delay, timeout and blind-delay threshold
- JSON report output and optional activity logging
- Offline self-test that checks the payload engine with no network
- Interactive menu when started without arguments

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.7+, standard library only

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OSQL` from the
[v1.0.1 release](https://github.com/owlsecx/OSQL/releases/tag/v1.0.1):

```bash
chmod +x OSQL
./OSQL --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OSQL.git
cd OSQL
pip install .          # installs the `OSQL` command
# or run it without installing:
python3 -m osql --help
```

---

## 🚀 Usage

```bash
OSQL                                                 # interactive menu
OSQL -u "http://example.com/item.php?id=1"           # GET parameter scan
OSQL -f "http://example.com/login"                   # form scan (POST)
OSQL -b "http://example.com/item.php?id=1"           # blind scan
OSQL -e "http://example.com/item.php?id=1"           # error analysis
OSQL -H "http://example.com/item.php?id=1"           # header injection scan
OSQL -B targets.txt -o report.json                   # batch scan, save JSON
OSQL -u "http://example.com/?id=1" -c "session=abc"  # with a session cookie
OSQL -u "http://example.com/?id=1" -p http://127.0.0.1:8080   # via proxy
OSQL -u "http://example.com/?id=1" -d 0.5 -t 15 -T 4.0        # delay/timeout/threshold
OSQL --self-test                                     # offline self-test
OSQL --help
```

Options: `-u/--url`, `-f/--form`, `-b/--blind`, `-e/--error`, `-H/--headers`,
`-B/--batch`, `-c/--cookie`, `-d/--delay`, `-t/--timeout`, `-T/--thresh`,
`-p/--proxy`, `-o/--output`, `-l/--log`, `--no-color`, `--self-test`,
`--version`.

---

## 🗂️ Project layout

```
osql/
  cli.py            command line
  menu.py           interactive menu
  modules.py        menu actions
  http.py           HTTP engine
  payloads.py       payload and DB-error database
  detector.py       core detection helpers
  url_scanner.py    GET parameter scanner
  form_scanner.py   form scanner
  blind_scanner.py  boolean and time-based blind scanner
  error_analyser.py error-based analyser
  header_scanner.py HTTP header scanner
  batch_scanner.py  batch runner
  report.py         JSON / CSV export and summaries
  selftest.py       offline self-test
```

---

## 🔍 Transparency

OSQL is fully open source: the complete code is in this repository, so you can read exactly what it does.
**No telemetry, no analytics, no licence check-in.** OSQL only talks to the
targets you point it at. Verify it yourself:

```bash
sudo strace -f -e trace=network ./OSQL --self-test   # watch every network call
firejail --net=none ./OSQL --self-test               # run with no network at all
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OSQL/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OSQL is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
