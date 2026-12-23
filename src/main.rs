#![forbid(unsafe_code)]

mod output;

use didik_apk::apk::{Apk, MAX_FILE};
use didik_apk::dex::{Dex, is_dex};
use didik_apk::res::Xml;
use didik_apk::search::{self, Query};
use didik_core::{Json, cli, text::safe};
use output::{CodeHits, json_header};
use std::process::ExitCode;

const TOOL: &str = "didik-apk";
const HELP: &str = "\
See what an Android app asks for and exposes, without installing or
decompiling it.

Usage: didik-apk <file> [options]

The file is an APK, a DEX file or a compiled XML file. Without options an APK
is summed up: permissions, what other apps can reach, links, code, signatures.

  --manifest         Print AndroidManifest.xml as text
  --xml PATH         Print another compiled XML file of the APK as text
  --offsets          With the two above: say where every element is
  --classes          List all classes
  --class NAME       Show a class in smali style, for example com.example.Main
  --find TEXT        Find strings that contain TEXT and the code that uses them
  --refs TEXT        Find types, fields and methods by name and the code that
                     uses them
  --ignore-case      With --find and --refs
  --limit N          Matches to show, and uses of each (default 50)
  --all              Also list components other apps cannot reach
  --json             Print JSON
  --fail-on LIST     Exit with 1 on these findings, for example
                     debuggable,cleartext, or on any
  --max-size N       Largest file to read (default 1073741824)
  --help, --version

Places are written as file:offset+length. Offsets inside a file of the APK
count from its unpacked contents, all others from the start of the APK.
Signatures are described, not validated.

Exit codes: 0 read successfully, 1 only with --fail-on, 2 could not be read or
nothing has the given name.
";

/// Most bytes of text for one class or XML file.
const MAX_TEXT: usize = 64 << 20;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => cli::fail(TOOL, &message),
    }
}

fn number(args: &cli::Args, name: &str, default: u64) -> Result<u64, String> {
    args.value(name).map_or(Ok(default), |v| {
        v.parse()
            .map_err(|_| format!("{name} needs a number, not {v}"))
    })
}

fn print(text: &str) -> Result<(), String> {
    cli::print(text).map_err(|e| e.to_string())
}

fn print_json(json: &Json) -> Result<(), String> {
    print(&(json.pretty() + "\n"))
}

fn run() -> Result<ExitCode, String> {
    let args = cli::Args::parse(
        std::env::args().skip(1),
        &[
            "--manifest",
            "--offsets",
            "--classes",
            "--ignore-case",
            "--all",
            "--json",
            "--help",
            "--version",
            "-h",
            "-V",
        ],
        &[
            "--xml",
            "--class",
            "--find",
            "--refs",
            "--limit",
            "--fail-on",
            "--max-size",
        ],
    )?;
    if args.has("--help") || args.has("-h") {
        print(HELP)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.has("--version") || args.has("-V") {
        print(&format!("{TOOL} {}\n", env!("CARGO_PKG_VERSION")))?;
        return Ok(ExitCode::SUCCESS);
    }
    let [path] = args.positional.as_slice() else {
        return Err("give one file, or --help".into());
    };
    let data = cli::read_file(path, number(&args, "--max-size", 1 << 30)?)?;
    let input = Input::open(path, &data)?;
    let json = args.has("--json");

    if args.has("--manifest") || args.value("--xml").is_some() {
        let name = args.value("--xml").unwrap_or("AndroidManifest.xml");
        return input.xml(name, args.has("--offsets"), json);
    }
    let limit = number(&args, "--limit", 50)?;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    if args.has("--classes") {
        return input.classes(json);
    }
    if let Some(name) = args.value("--class") {
        return input.class(name, json);
    }
    let query = |text| Query {
        text,
        ignore_case: args.has("--ignore-case"),
        max_hits: limit,
        max_uses: limit,
    };
    if let Some(text) = args.value("--find") {
        return input.search(&query(text), true, json);
    }
    if let Some(text) = args.value("--refs") {
        return input.search(&query(text), false, json);
    }
    let Input::Apk(apk) = &input else {
        return Err(match input {
            Input::Dex(_) => "a DEX file on its own: use --classes, --class, --find or --refs",
            _ => "a compiled XML file: use --manifest to print it",
        }
        .into());
    };
    let idsig = format!("{path}.idsig");
    let idsig = match std::path::Path::new(&idsig).exists() {
        true => Some(cli::read_file(&idsig, 64 << 20)?),
        false => None,
    };
    let overview = apk.overview(idsig.as_deref());
    if json {
        print_json(&output::overview_json(&overview, &data))?;
    } else {
        print(&output::overview_text(&overview, args.has("--all")))?;
    }
    if overview.manifest.is_none() {
        return Ok(ExitCode::from(2));
    }
    let failed = args.value("--fail-on").is_some_and(|list| {
        let wanted: Vec<_> = list.split(',').map(str::trim).collect();
        let mut findings = overview.findings.iter();
        findings.any(|f| wanted.contains(&"any") || wanted.contains(&f.id))
    });
    Ok(ExitCode::from(u8::from(failed)))
}

enum Input<'a> {
    Apk(Box<Apk<'a>>),
    Dex(&'a [u8]),
    Xml(&'a [u8]),
}

impl<'a> Input<'a> {
    fn open(path: &str, data: &'a [u8]) -> Result<Self, String> {
        if is_dex(data) {
            return Ok(Input::Dex(data));
        }
        if data.starts_with(&[3, 0, 8, 0]) {
            return Ok(Input::Xml(data));
        }
        let apk = Apk::parse(data).map_err(|e| format!("{path}: {e}"))?;
        Ok(Input::Apk(Box::new(apk)))
    }

    fn xml(&self, name: &str, offsets: bool, json: bool) -> Result<ExitCode, String> {
        let mut warnings = Vec::new();
        let (text, cut) = match self {
            Input::Apk(apk) => apk
                .xml_text(name, offsets, MAX_TEXT, &mut warnings)
                .map_err(|e| format!("{name}: {e}"))?,
            Input::Xml(data) => {
                let xml = Xml::parse(data).map_err(|e| e.to_string())?;
                warnings.extend(xml.problems.iter().map(ToString::to_string));
                xml.to_text(None, offsets, MAX_TEXT)
            }
            Input::Dex(_) => return Err("a DEX file has no XML".into()),
        };
        if cut {
            warnings.push(format!("cut after about {MAX_TEXT} bytes"));
        }
        if json {
            let json = json_header()
                .with("file", name)
                .with("xml", text)
                .with("warnings", warnings);
            print_json(&json)?;
        } else {
            print(&text)?;
            to_stderr(&warnings);
        }
        Ok(ExitCode::SUCCESS)
    }

    /// Calls `each` with every DEX file, one in memory at a time, until it
    /// returns false.
    fn each_dex(
        &self,
        warnings: &mut Vec<String>,
        mut each: impl FnMut(&str, &Dex<'_>, &mut Vec<String>) -> Result<bool, String>,
    ) -> Result<(), String> {
        let mut visit = |name: &str, data: &[u8], warnings: &mut Vec<String>| {
            let files = match Dex::parse_all(data) {
                Ok(files) => files,
                Err(e) => {
                    warnings.push(format!("{name}: {e}"));
                    return Ok(true);
                }
            };
            for dex in &files {
                let problems = dex.problems.iter().take(20);
                warnings.extend(problems.map(|e| format!("{name}: {e}")));
                if !each(name, dex, warnings)? {
                    return Ok(false);
                }
            }
            Ok::<_, String>(true)
        };
        match self {
            Input::Dex(data) => {
                // Alone in its file, so there is no name to tell it apart.
                if Dex::parse(data).is_err() {
                    Dex::parse_all(data).map_err(|e| e.to_string())?;
                }
                visit("", data, warnings)?;
            }
            Input::Apk(apk) => {
                for name in apk.dex_files() {
                    let Some(data) = apk.read(&name, MAX_FILE, warnings) else {
                        continue;
                    };
                    if !visit(&name, &data, warnings)? {
                        break;
                    }
                }
            }
            Input::Xml(_) => return Err("a compiled XML file has no code".into()),
        }
        Ok(())
    }

    fn classes(&self, json: bool) -> Result<ExitCode, String> {
        let mut warnings = Vec::new();
        let mut list = Vec::new();
        self.each_dex(&mut warnings, |file, dex, _| {
            if json {
                list.extend(dex.class_defs().map(|c| output::class_json(file, dex, &c)));
            } else {
                print(&output::classes_text(file, dex))?;
            }
            Ok(true)
        })?;
        if json {
            let json = json_header()
                .with("classes", Json::Array(list))
                .with("warnings", warnings);
            print_json(&json)?;
        } else {
            to_stderr(&warnings);
        }
        Ok(ExitCode::SUCCESS)
    }

    fn class(&self, name: &str, json: bool) -> Result<ExitCode, String> {
        let mut warnings = Vec::new();
        let mut found = false;
        self.each_dex(&mut warnings, |file, dex, warnings| {
            let Some(class) = dex.find_class(name) else {
                return Ok(true);
            };
            found = true;
            let (text, cut) = dex.class_text(&class, MAX_TEXT);
            if cut {
                warnings.push(format!("cut after about {MAX_TEXT} bytes"));
            }
            if json {
                let json = output::class_members_json(file, dex, &class)
                    .with("smali", text)
                    .with("warnings", std::mem::take(warnings));
                print_json(&json)?;
            } else {
                if !file.is_empty() {
                    print(&format!("# {}\n", safe(file)))?;
                }
                print(&text)?;
            }
            // Android uses the first class of a name, too.
            Ok(false)
        })?;
        to_stderr(&warnings);
        if !found {
            return Err(format!("no class {name}"));
        }
        Ok(ExitCode::SUCCESS)
    }

    fn search(&self, query: &Query<'_>, strings: bool, json: bool) -> Result<ExitCode, String> {
        let mut warnings = Vec::new();
        let mut all: Vec<CodeHits> = Vec::new();
        self.each_dex(&mut warnings, |file, dex, warnings| {
            let mut found = match strings {
                true => search::strings(dex, query),
                false => search::names(dex, query),
            };
            let place = if file.is_empty() { "" } else { ": " };
            let texts = found.warnings.drain(..);
            warnings.extend(texts.map(|w| format!("{file}{place}{w}")));
            all.push((file.to_owned(), found));
            Ok(true)
        })?;
        if json {
            print_json(&output::hits_json(&all, query, warnings))?;
        } else {
            print(&output::hits_text(&all))?;
            to_stderr(&warnings);
        }
        Ok(ExitCode::SUCCESS)
    }
}

/// Warnings about output that is meant to be used as it is.
fn to_stderr(warnings: &[String]) {
    for w in warnings {
        eprintln!("{TOOL}: warning: {}", safe(w));
    }
}
