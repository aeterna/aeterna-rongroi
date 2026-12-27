// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

//! `cargo xtask site`: builds the landing page from `site/` and writes `release.json`, the one description
//! of the latest published release that the landing page and other sites read.
//!
//! The release list and `SHA256SUMS` are files the Pages workflow downloads; this command reads files only.
//! Every release so far is a GitHub pre-release, so GitHub's "latest release" is empty and the choice is made
//! here: not a draft, not a `-rc.N` rehearsal, newest `published_at`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::release::{ReleaseTag, parse_sums};

/// Releases listed in `release.json` besides the latest.
const HISTORY: usize = 5;

#[derive(clap::Args)]
pub struct Args {
    /// JSON array from `GET /repos/{repo}/releases`.
    #[arg(long)]
    releases: PathBuf,
    /// Print the tag of the latest published release and stop.
    #[arg(long, conflicts_with_all = ["sums", "out"])]
    latest_tag: bool,
    /// `SHA256SUMS` of that release.
    #[arg(long, required_unless_present = "latest_tag")]
    sums: Option<PathBuf>,
    /// Directory to write the built site into; it must not exist yet.
    #[arg(long, required_unless_present = "latest_tag")]
    out: Option<PathBuf>,
    /// `rules/` as it is in the latest release's tag, counted into `release.json`. Never the working tree:
    /// `dev` can hold rules no release ships yet.
    #[arg(long, required_unless_present = "latest_tag")]
    rules: Option<PathBuf>,
    /// `owner/name` of the repository.
    #[arg(long, default_value = "aeterna/aeterna-rongroi")]
    repo: String,
}

/// The fields of a GitHub release this command reads.
#[derive(Debug, Deserialize)]
pub struct GhRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    html_url: String,
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
pub struct GhAsset {
    name: String,
    size: u64,
    browser_download_url: String,
    /// `sha256:<hex>`, computed by GitHub on upload.
    digest: Option<String>,
}

/// `release.json`. Adding a field keeps `schema` at 1; removing one or changing what it means is schema 2.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Manifest {
    schema: u32,
    product: &'static str,
    latest: Latest,
    history: Vec<Past>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Latest {
    version: String,
    tag: String,
    /// `pre-alpha` while GitHub marks the release a pre-release or the major version is `0`, `stable` after.
    channel: &'static str,
    published_at: String,
    release_url: String,
    sums_url: String,
    files: BTreeMap<&'static str, File>,
    stats: Stats,
}

/// What the release's rule set holds: rules (evidence rows) and timeline selectors (ADR 0051), and the rules
/// by `status`. Counted from the tag's `rules/`, so a page can say "52 rules" without anyone typing 52.
#[derive(Debug, Serialize, PartialEq, Eq, Default)]
pub struct Stats {
    rules: usize,
    selectors: usize,
    experimental: usize,
    test: usize,
    stable: usize,
}

#[derive(Deserialize)]
struct RuleHead {
    status: String,
    #[serde(default)]
    role: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct File {
    name: String,
    url: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Past {
    version: String,
    tag: String,
    published_at: String,
    release_url: String,
}

pub fn run(root: &Path, args: &Args) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(&args.releases)
        .with_context(|| format!("reading {}", args.releases.display()))?;
    let releases: Vec<GhRelease> =
        serde_json::from_str(&text).context("the release list is not GitHub's release JSON")?;
    let published = published(&releases)?;
    let Some((latest, _)) = published.first() else {
        bail!("site: no published release that is not a rehearsal");
    };
    if args.latest_tag {
        println!("{}", latest.tag_name);
        return Ok(());
    }
    let (Some(sums), Some(out), Some(rules)) = (&args.sums, &args.out, &args.rules) else {
        bail!("site: --sums, --out and --rules are required");
    };
    let sums =
        std::fs::read_to_string(sums).with_context(|| format!("reading {}", sums.display()))?;
    let mut manifest = manifest(&published, &sums, &args.repo)?;
    manifest.latest.stats = count_rules(rules)?;
    build(&root.join("site"), out, &manifest)?;
    println!(
        "site: {} ({}) written to {}",
        manifest.latest.version,
        manifest.latest.tag,
        out.display()
    );
    Ok(())
}

/// Published releases that are not rehearsals, newest first, each with its parsed tag.
fn published(releases: &[GhRelease]) -> anyhow::Result<Vec<(&GhRelease, ReleaseTag)>> {
    let mut found = Vec::new();
    for release in releases.iter().filter(|r| !r.draft) {
        let tag = ReleaseTag::parse(&release.tag_name)?;
        if tag.rc.is_some() {
            continue;
        }
        let Some(at) = &release.published_at else {
            bail!(
                "release {} is not a draft but has no published_at",
                release.tag_name
            );
        };
        let at: jiff::Timestamp = at
            .parse()
            .with_context(|| format!("release {}: published_at `{at}`", release.tag_name))?;
        found.push((release, tag, at));
    }
    found.sort_by_key(|entry| std::cmp::Reverse(entry.2));
    Ok(found.into_iter().map(|(r, t, _)| (r, t)).collect())
}

/// `release.json` for the first of `published`, after checking each executable's GitHub digest against the
/// line for it in `SHA256SUMS`.
fn manifest(
    published: &[(&GhRelease, ReleaseTag)],
    sums: &str,
    repo: &str,
) -> anyhow::Result<Manifest> {
    let Some((release, tag)) = published.first() else {
        bail!("site: no published release that is not a rehearsal");
    };
    let sums = parse_sums(sums)?;
    let prefix = format!(
        "https://github.com/{repo}/releases/download/{}/",
        release.tag_name
    );
    let asset = |name: &str| -> anyhow::Result<&GhAsset> {
        let found = release
            .assets
            .iter()
            .find(|a| a.name == name)
            .with_context(|| format!("release {} has no file `{name}`", release.tag_name))?;
        if found.browser_download_url != format!("{prefix}{name}") {
            bail!(
                "release {}: `{name}` downloads from `{}`, not from this release",
                release.tag_name,
                found.browser_download_url
            );
        }
        Ok(found)
    };
    let file = |name: String| -> anyhow::Result<File> {
        let found = asset(&name)?;
        let listed = sums.iter().find(|s| s.name == name).with_context(|| {
            format!(
                "SHA256SUMS of {} has no line for `{name}`",
                release.tag_name
            )
        })?;
        let digest = found
            .digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .with_context(|| format!("GitHub gives no sha256 digest for `{name}`"))?;
        if digest != listed.sha256 {
            bail!(
                "`{name}`: SHA256SUMS says {} but GitHub's digest of the uploaded file is {digest}",
                listed.sha256
            );
        }
        Ok(File {
            url: found.browser_download_url.clone(),
            size: found.size,
            sha256: listed.sha256.clone(),
            name,
        })
    };
    let version = &tag.version;
    let mut files = BTreeMap::new();
    files.insert(
        "gui",
        file(format!("aeterna-rongroi-{version}-windows-x64.exe"))?,
    );
    files.insert(
        "cli",
        file(format!("aeterna-rongroi-cli-{version}-windows-x64.exe"))?,
    );
    Ok(Manifest {
        schema: 1,
        product: "aeterna-rongroi",
        latest: Latest {
            version: version.clone(),
            tag: release.tag_name.clone(),
            channel: if release.prerelease || version.starts_with("0.") {
                "pre-alpha"
            } else {
                "stable"
            },
            published_at: release.published_at.clone().unwrap_or_default(),
            release_url: release.html_url.clone(),
            sums_url: asset("SHA256SUMS")?.browser_download_url.clone(),
            files,
            stats: Stats::default(),
        },
        history: published
            .iter()
            .skip(1)
            .take(HISTORY)
            .map(|(r, t)| Past {
                version: t.version.clone(),
                tag: r.tag_name.clone(),
                published_at: r.published_at.clone().unwrap_or_default(),
                release_url: r.html_url.clone(),
            })
            .collect(),
    })
}

/// Counts every `rule.yaml` under `rules`: `role: timeline` is a selector, anything else a rule, counted by
/// `status`. An unknown status, or no rule at all, is an error rather than a page that says "0 rules".
fn count_rules(rules: &Path) -> anyhow::Result<Stats> {
    let mut files = Vec::new();
    find_rule_files(rules, &mut files)?;
    let mut stats = Stats::default();
    for path in files {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let head: RuleHead =
            serde_saphyr::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if head.role.as_deref() == Some("timeline") {
            stats.selectors += 1;
            continue;
        }
        stats.rules += 1;
        match head.status.as_str() {
            "experimental" => stats.experimental += 1,
            "test" => stats.test += 1,
            "stable" => stats.stable += 1,
            other => bail!("{}: unknown status `{other}`", path.display()),
        }
    }
    if stats.rules == 0 {
        bail!("site: no rule.yaml under {}", rules.display());
    }
    Ok(stats)
}

fn find_rule_files(dir: &Path, found: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            find_rule_files(&path, found)?;
        } else if path.file_name().is_some_and(|name| name == "rule.yaml") {
            found.push(path);
        }
    }
    Ok(())
}

/// The values `{{rongroi.*}}` placeholders in `site/` are replaced with.
fn placeholders(manifest: &Manifest) -> BTreeMap<&'static str, String> {
    let latest = &manifest.latest;
    BTreeMap::from([
        ("rongroi.version", latest.version.clone()),
        ("rongroi.rules", latest.stats.rules.to_string()),
        ("rongroi.selectors", latest.stats.selectors.to_string()),
        ("rongroi.release_url", latest.release_url.clone()),
        (
            "rongroi.published_date",
            latest.published_at.get(..10).unwrap_or_default().to_owned(),
        ),
    ])
}

/// Replaces every `{{name}}`; an unknown name or an unclosed `{{` is an error, so a typo never reaches the page.
fn fill(text: &str, values: &BTreeMap<&'static str, String>, file: &str) -> anyhow::Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .with_context(|| format!("{file}: `{{{{` without a closing `}}}}`"))?;
        let name = after[..end].trim();
        let value = values
            .get(name)
            .with_context(|| format!("{file}: unknown placeholder `{{{{{name}}}}}`"))?;
        out.push_str(value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Copies `site/` to `out`, filling placeholders in HTML, XML and text, and writes `release.json` beside it.
fn build(site: &Path, out: &Path, manifest: &Manifest) -> anyhow::Result<()> {
    if out.exists() {
        bail!("site: {} already exists", out.display());
    }
    let values = placeholders(manifest);
    copy(site, site, out, &values)?;
    let mut json = serde_json::to_string_pretty(manifest)?;
    json.push('\n');
    std::fs::write(out.join("release.json"), json).context("writing release.json")?;
    Ok(())
}

fn copy(
    site: &Path,
    dir: &Path,
    out: &Path,
    values: &BTreeMap<&'static str, String>,
) -> anyhow::Result<()> {
    let target = out.join(dir.strip_prefix(site)?);
    std::fs::create_dir_all(&target).with_context(|| format!("creating {}", target.display()))?;
    let mut entries = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            copy(site, &path, out, values)?;
            continue;
        }
        let dest = target.join(entry.file_name());
        let templated = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("html" | "xml" | "txt")
        );
        if templated {
            let shown = path.strip_prefix(site)?.display().to_string();
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            std::fs::write(&dest, fill(&text, values, &shown)?)?;
        } else {
            std::fs::copy(&path, &dest).with_context(|| format!("copying {}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_GUI: &str = "dee6629f9fbbf3d5fa7798ca3a25c2e8777d061515bb594c35ec1e0da2e5589c";
    const SHA_CLI: &str = "f43b0898e6bb752fb330900323378568089546ed17ce4f0509eb81fb390735cc";

    fn asset(tag: &str, name: &str, sha: &str) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "size": 100,
            "browser_download_url":
                format!("https://github.com/aeterna/aeterna-rongroi/releases/download/{tag}/{name}"),
            "digest": format!("sha256:{sha}"),
        })
    }

    fn release(
        tag: &str,
        version: &str,
        published: Option<&str>,
        draft: bool,
    ) -> serde_json::Value {
        release_with_prerelease(tag, version, published, draft, true)
    }

    fn release_with_prerelease(
        tag: &str,
        version: &str,
        published: Option<&str>,
        draft: bool,
        prerelease: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "tag_name": tag,
            "draft": draft,
            "prerelease": prerelease,
            "published_at": published,
            "html_url": format!("https://github.com/aeterna/aeterna-rongroi/releases/tag/{tag}"),
            "assets": [
                asset(tag, &format!("aeterna-rongroi-{version}-windows-x64.exe"), SHA_GUI),
                asset(tag, &format!("aeterna-rongroi-cli-{version}-windows-x64.exe"), SHA_CLI),
                asset(tag, "SHA256SUMS", &"0".repeat(64)),
            ],
        })
    }

    fn sums(version: &str) -> String {
        format!(
            "{SHA_GUI}  aeterna-rongroi-{version}-windows-x64.exe\n{SHA_CLI}  aeterna-rongroi-cli-{version}-windows-x64.exe\n"
        )
    }

    fn parse(list: &[serde_json::Value]) -> Vec<GhRelease> {
        serde_json::from_value(serde_json::Value::Array(list.to_vec())).unwrap()
    }

    fn build_manifest(list: &[serde_json::Value], sums_text: &str) -> anyhow::Result<Manifest> {
        let releases = parse(list);
        let published = published(&releases)?;
        manifest(&published, sums_text, "aeterna/aeterna-rongroi")
    }

    #[test]
    fn picks_the_newest_published_release_past_drafts_and_rehearsals() {
        let list = [
            release("v2026.10.10-0.9.0", "0.9.0", None, true),
            release(
                "v2026.10.09-0.8.2-rc.1",
                "0.8.2",
                Some("2026-10-09T10:00:00Z"),
                false,
            ),
            release(
                "v2026.10.09-0.8.1",
                "0.8.1",
                Some("2026-10-09T07:34:16Z"),
                false,
            ),
            release(
                "v2026.10.09-0.8.0",
                "0.8.0",
                Some("2026-10-09T04:52:00Z"),
                false,
            ),
        ];
        let manifest = build_manifest(&list, &sums("0.8.1")).unwrap();
        assert_eq!(manifest.latest.version, "0.8.1");
        assert_eq!(manifest.latest.channel, "pre-alpha");
        assert_eq!(manifest.latest.files["gui"].sha256, SHA_GUI);
        assert_eq!(
            manifest.latest.files["cli"].name,
            "aeterna-rongroi-cli-0.8.1-windows-x64.exe"
        );
        assert_eq!(manifest.history.len(), 1);
        assert_eq!(manifest.history[0].version, "0.8.0");
    }

    #[test]
    fn a_0_x_release_that_is_not_a_prerelease_is_pre_alpha() {
        let list = [release_with_prerelease(
            "v2026.12.17-0.18.0",
            "0.18.0",
            Some("2026-12-17T10:00:00Z"),
            false,
            false,
        )];
        let manifest = build_manifest(&list, &sums("0.18.0")).unwrap();
        assert_eq!(manifest.latest.channel, "pre-alpha");
    }

    #[test]
    fn a_1_x_release_is_stable() {
        let list = [release_with_prerelease(
            "v2026.12.17-1.0.0",
            "1.0.0",
            Some("2026-12-17T10:00:00Z"),
            false,
            false,
        )];
        let manifest = build_manifest(&list, &sums("1.0.0")).unwrap();
        assert_eq!(manifest.latest.channel, "stable");
    }

    #[test]
    fn a_digest_that_differs_from_sha256sums_stops_the_build() {
        let list = [release(
            "v2026.10.09-0.8.1",
            "0.8.1",
            Some("2026-10-09T07:34:16Z"),
            false,
        )];
        let wrong = sums("0.8.1").replace(SHA_CLI, &"1".repeat(64));
        let error = build_manifest(&list, &wrong).unwrap_err().to_string();
        assert!(error.contains("GitHub's digest"), "{error}");
    }

    #[test]
    fn a_missing_executable_stops_the_build() {
        let mut one = release(
            "v2026.10.09-0.8.1",
            "0.8.1",
            Some("2026-10-09T07:34:16Z"),
            false,
        );
        one["assets"].as_array_mut().unwrap().remove(1);
        let error = build_manifest(&[one], &sums("0.8.1"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("has no file"), "{error}");
    }

    #[test]
    fn a_file_served_from_another_place_stops_the_build() {
        let mut one = release(
            "v2026.10.09-0.8.1",
            "0.8.1",
            Some("2026-10-09T07:34:16Z"),
            false,
        );
        one["assets"][0]["browser_download_url"] = "https://example.invalid/x.exe".into();
        let error = build_manifest(&[one], &sums("0.8.1"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("not from this release"), "{error}");
    }

    #[test]
    fn only_rehearsals_is_an_error() {
        let list = [release(
            "v2026.10.09-0.8.2-rc.1",
            "0.8.2",
            Some("2026-10-09T10:00:00Z"),
            false,
        )];
        assert!(build_manifest(&list, &sums("0.8.2")).is_err());
    }

    fn write_rule(dir: &Path, path: &str, status: &str, role: Option<&str>) {
        let file = dir.join(path).join("rule.yaml");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let role = role.map(|r| format!("role: {r}\n")).unwrap_or_default();
        std::fs::write(
            file,
            format!("id: x\nstatus: {status}\n{role}collector: prefetch\n"),
        )
        .unwrap();
    }

    #[test]
    fn rules_and_selectors_are_counted_apart() {
        let dir = std::env::temp_dir().join(format!("rongroi-rules-{}", uuid::Uuid::new_v4()));
        write_rule(&dir, "bam/a/one", "experimental", None);
        write_rule(&dir, "bam/a/two", "test", Some("evidence"));
        write_rule(&dir, "pca/timeline/three", "experimental", Some("timeline"));
        std::fs::create_dir_all(dir.join("i18n")).unwrap();
        std::fs::write(dir.join("i18n/th.yaml"), "x: y\n").unwrap();
        let stats = count_rules(&dir).unwrap();
        assert_eq!(
            stats,
            Stats {
                rules: 2,
                selectors: 1,
                experimental: 1,
                test: 1,
                stable: 0,
            }
        );
        write_rule(&dir, "bam/a/four", "retired", None);
        assert!(
            count_rules(&dir)
                .unwrap_err()
                .to_string()
                .contains("unknown status")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_shipped_rules_count_as_every_rule_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let stats = count_rules(&root.join("rules")).unwrap();
        let mut files = Vec::new();
        find_rule_files(&root.join("rules"), &mut files).unwrap();
        assert_eq!(stats.rules + stats.selectors, files.len());
        assert_eq!(stats.rules, stats.experimental + stats.test + stats.stable);
        assert!(stats.selectors > 0);
    }

    #[test]
    fn placeholders_are_filled_and_typos_fail() {
        let values = BTreeMap::from([("rongroi.version", "0.8.1".to_owned())]);
        assert_eq!(
            fill(
                "รุ่น {{rongroi.version}} · {{ rongroi.version }}",
                &values,
                "t"
            )
            .unwrap(),
            "รุ่น 0.8.1 · 0.8.1"
        );
        assert!(fill("{{rongroi.release}}", &values, "t").is_err());
        assert!(fill("{{rongroi.version", &values, "t").is_err());
    }

    /// The questions and answers of a page's `<details>` FAQ, in page order.
    fn faq_on_page(page: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let mut rest = page;
        while let Some(start) = rest.find("<details><summary>") {
            rest = &rest[start + "<details><summary>".len()..];
            let (question, after) = rest.split_once("</summary><p>").unwrap();
            let (answer, after) = after.split_once("</p></details>").unwrap();
            found.push((question.to_owned(), answer.to_owned()));
            rest = after;
        }
        found
    }

    /// The questions and answers of the page's `FAQPage` JSON-LD, in order.
    fn faq_in_json_ld(page: &str) -> Vec<(String, String)> {
        let (_, after) = page
            .split_once("<script type=\"application/ld+json\">")
            .unwrap();
        let (json, _) = after.split_once("</script>").unwrap();
        let data: serde_json::Value = serde_json::from_str(json).unwrap();
        let faq = data["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["@type"] == "FAQPage")
            .expect("a FAQPage node");
        faq["mainEntity"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                (
                    q["name"].as_str().unwrap().to_owned(),
                    q["acceptedAnswer"]["text"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn the_faq_structured_data_says_what_the_page_says() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        for page in ["site/index.html", "site/en/index.html"] {
            let text = std::fs::read_to_string(root.join(page)).unwrap();
            let shown = faq_on_page(&text);
            assert!(!shown.is_empty(), "{page}: no FAQ found");
            assert_eq!(
                shown,
                faq_in_json_ld(&text),
                "{page}: FAQ and FAQPage differ"
            );
        }
    }

    #[test]
    fn the_shipped_site_builds_from_a_release() {
        let list = [release(
            "v2026.10.09-0.8.1",
            "0.8.1",
            Some("2026-10-09T07:34:16Z"),
            false,
        )];
        let manifest = build_manifest(&list, &sums("0.8.1")).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let out = std::env::temp_dir().join(format!("rongroi-site-{}", uuid::Uuid::new_v4()));
        build(&root.join("site"), &out, &manifest).unwrap();
        let page = std::fs::read_to_string(out.join("index.html")).unwrap();
        assert!(page.contains("0.8.1"));
        assert!(!page.contains("{{"));
        assert!(out.join("release.json").is_file());
        assert!(out.join("en/index.html").is_file());
        let llms = std::fs::read_to_string(out.join("llms.txt")).unwrap();
        assert!(llms.starts_with("# aeterna-rongroi\n"));
        assert!(llms.contains("Latest release: 0.8.1 (2026-10-09)"));
        assert!(!llms.contains("{{"));
        std::fs::remove_dir_all(&out).unwrap();
    }

    const SCENE_LAST_TH: &str = "จบตรงนี้ ไม่มีคะแนน ไม่มีคำว่าผ่านหรือไม่ผ่าน คนเป็นผู้ตัดสิน";
    const SCENE_LAST_EN: &str = "It ends here: no score, no pass or fail. A person decides.";
    // REUSE-IgnoreStart
    const SCENE_SCRIPT_HEADER: &str = concat!(
        "// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors\n",
        "// SPDX-License-Identifier: GPL-3.0-or-later\n",
        "// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.\n",
    );
    // REUSE-IgnoreEnd

    fn site_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
    }

    /// Where the attribute `name` starts in one opening tag, if the tag carries it. A word inside a
    /// quoted value is not an attribute, so `aria-label="x hidden"` does not carry `hidden`.
    fn find_attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
        let mut quote = None;
        for (at, c) in tag.char_indices() {
            match quote {
                Some(open) => {
                    if c == open {
                        quote = None;
                    }
                }
                None => {
                    if c == '"' || c == '\'' {
                        quote = Some(c);
                    } else if tag[at..].starts_with(name) {
                        let before = tag[..at]
                            .chars()
                            .next_back()
                            .is_none_or(char::is_whitespace);
                        let after = &tag[at + name.len()..];
                        let boundary = after.is_empty()
                            || after.starts_with('=')
                            || after
                                .starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/');
                        if before && boundary {
                            return Some(after);
                        }
                    }
                }
            }
        }
        None
    }

    fn has_attribute(tag: &str, name: &str) -> bool {
        find_attribute(tag, name).is_some()
    }
    fn attribute_value(tag: &str, name: &str) -> Option<String> {
        let rest = find_attribute(tag, name)?.trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        if let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let value = &rest[1..];
            value.find(quote).map(|end| value[..end].to_owned())
        } else {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .unwrap_or(rest.len());
            Some(rest[..end].to_owned())
        }
    }

    fn data_msg_names(root: &str) -> Vec<String> {
        let mut names = Vec::new();
        let mut rest = root;
        while let Some(at) = rest.find("data-msg-") {
            let after = &rest[at..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(after.len());
            names.push(after[..end].to_owned());
            rest = &after[end..];
        }
        names.sort();
        names.dedup();
        names
    }

    /// Every opening tag in `text`; closing tags, comments and declarations are skipped.
    fn opening_tags(text: &str) -> Vec<&str> {
        let mut tags = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find('<') {
            let after = &rest[start..];
            if after.starts_with("</") || after.starts_with("<!") || after.starts_with("<?") {
                let Some(end) = after.find('>') else {
                    break;
                };
                rest = &after[end + 1..];
                continue;
            }
            let Some(end) = after.find('>') else {
                break;
            };
            tags.push(&after[..=end]);
            rest = &after[end + 1..];
        }
        tags
    }

    fn tag_with<'a>(text: &'a str, name: &str) -> Result<&'a str, String> {
        let mut found = opening_tags(text)
            .into_iter()
            .filter(|tag| has_attribute(tag, name));
        let tag = found
            .next()
            .ok_or_else(|| format!("no element has `{name}`"))?;
        if found.next().is_some() {
            return Err(format!("more than one element has `{name}`"));
        }
        Ok(tag)
    }

    const PAGES: [&str; 2] = ["site/index.html", "site/en/index.html"];
    const LANES: [&str; 5] = ["file", "usn", "prefetch", "userassist", "evtx"];

    fn read(path: &str) -> String {
        std::fs::read_to_string(site_root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    fn attr_values(text: &str, name: &str) -> Vec<String> {
        opening_tags(text)
            .into_iter()
            .filter_map(|tag| attribute_value(tag, name))
            .collect()
    }

    fn squash(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn tag_with_value<'a>(text: &'a str, name: &str, value: &str) -> Result<&'a str, String> {
        let mut found = opening_tags(text)
            .into_iter()
            .filter(|tag| attribute_value(tag, name).as_deref() == Some(value));
        let tag = found
            .next()
            .ok_or_else(|| format!("no element has `{name}=\"{value}\"`"))?;
        if found.next().is_some() {
            return Err(format!("more than one element has `{name}=\"{value}\"`"));
        }
        Ok(tag)
    }

    fn tag_with_class<'a>(text: &'a str, class: &str) -> Result<&'a str, String> {
        let mut found = opening_tags(text).into_iter().filter(|tag| {
            attribute_value(tag, "class")
                .is_some_and(|classes| classes.split_whitespace().any(|name| name == class))
        });
        let tag = found
            .next()
            .ok_or_else(|| format!("no element has class `{class}`"))?;
        if found.next().is_some() {
            return Err(format!("more than one element has class `{class}`"));
        }
        Ok(tag)
    }

    /// The one element that carries `hook`, from its opening tag to the first `close` after it.
    fn element<'a>(page: &'a str, hook: &str, close: &str) -> Result<&'a str, String> {
        let tag = tag_with(page, hook)?;
        element_from(page, tag, close)
    }

    /// The element starting at `start_tag`, through the first `close` after it.
    fn element_from<'a>(page: &'a str, start_tag: &str, close: &str) -> Result<&'a str, String> {
        let start = page
            .find(start_tag)
            .ok_or_else(|| format!("`{start_tag}` is not in the page"))?;
        let end = page[start..]
            .find(close)
            .ok_or_else(|| format!("the `{start_tag}` element never closes"))?;
        Ok(&page[start..start + end + close.len()])
    }

    fn strip_tags(html: &str) -> String {
        let mut out = String::new();
        let mut rest = html;
        while let Some(start) = rest.find('<') {
            out.push_str(&rest[..start]);
            let Some(end) = rest[start..].find('>') else {
                return out;
            };
            rest = &rest[start + end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// Every `<a>...</a>` in `html`: its opening tag and its text without tags.
    fn anchors(html: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let mut rest = html;
        while let Some(start) = rest.find("<a") {
            let after = &rest[start..];
            let boundary = after
                .as_bytes()
                .get(2)
                .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'>');
            if !boundary {
                rest = &after[2..];
                continue;
            }
            let Some(open_end) = after.find('>') else {
                break;
            };
            let body = &after[open_end + 1..];
            let Some(close) = body.find("</a>") else {
                break;
            };
            found.push((
                after[..=open_end].to_owned(),
                squash(&strip_tags(&body[..close])),
            ));
            rest = &body[close + 4..];
        }
        found
    }

    fn slabs_figure(page: &str) -> Result<&str, String> {
        element(page, "data-slabs", "</figure>")
    }

    /// The days of the marks in one `data-traces` value, a JSON array with its quotes as entities.
    fn trace_days(value: &str) -> Result<Vec<f64>, String> {
        let marks: Vec<serde_json::Value> = serde_json::from_str(&value.replace("&quot;", "\""))
            .map_err(|e| format!("`data-traces` is not JSON: {e}"))?;
        marks
            .iter()
            .map(|mark| {
                let label = mark["label"].as_str().unwrap_or_default();
                if label.is_empty() {
                    return Err("a trace has no label".to_owned());
                }
                mark["day"]
                    .as_f64()
                    .ok_or_else(|| "a trace has no day".to_owned())
            })
            .collect()
    }

    /// s1: one figure with the five sources, the example tag, and every control and the canvas `hidden`, so
    /// that without script the list alone says it.
    fn check_slabs(page: &str, example: &str) -> Result<(), String> {
        let figure = slabs_figure(page)?;
        if attr_values(figure, "data-lane") != LANES {
            return Err("the figure does not have the five sources in order".to_owned());
        }
        if !figure.contains(example) {
            return Err(format!("the figure does not say `{example}`"));
        }
        for hook in [
            "data-slabs-canvas",
            "data-slabs-play",
            "data-slabs-delete",
            "data-slabs-admin",
            "data-slabs-day",
            "data-slabs-day-label",
            "data-slabs-day-out",
        ] {
            if !has_attribute(tag_with(figure, hook)?, "hidden") {
                return Err(format!("`{hook}` is not `hidden` in the HTML"));
            }
        }
        if attribute_value(tag_with(figure, "data-slabs-status")?, "role").as_deref()
            != Some("status")
        {
            return Err("the figure has no live status line".to_owned());
        }
        let slider = tag_with(figure, "data-slabs-day")?;
        for (name, expected) in [("type", "range"), ("min", "0"), ("max", "30")] {
            if attribute_value(slider, name).as_deref() != Some(expected) {
                return Err(format!("the slider's `{name}` is not `{expected}`"));
            }
        }
        for lane in opening_tags(figure)
            .into_iter()
            .filter(|tag| has_attribute(tag, "data-lane"))
        {
            let days: f64 = attribute_value(lane, "data-days")
                .and_then(|days| days.parse().ok())
                .ok_or_else(|| "a source has no `data-days`".to_owned())?;
            let traces = attribute_value(lane, "data-traces")
                .ok_or_else(|| "a source has no `data-traces`".to_owned())?;
            if trace_days(&traces)?.iter().any(|day| *day > days) {
                return Err("a trace is older than its source reaches".to_owned());
            }
        }
        Ok(())
    }

    /// s2: no "clean", "safe" or "trusted", and no pass or fail, in the figure or the section beside it.
    fn check_words(text: &str) -> Result<(), String> {
        let lower = squash(text).to_lowercase();
        for word in [
            "clean",
            "safe",
            "trusted",
            "pass",
            "สะอาด",
            "ปลอดภัย",
            "ผ่าน",
            "✓",
            "✔",
        ] {
            if lower.contains(word) {
                return Err(format!("the text says `{word}`"));
            }
        }
        Ok(())
    }

    /// j1: a script starts with the neighbours' three header lines and holds no words of its own.
    fn check_script_header(js: &str) -> Result<(), String> {
        if !js.starts_with(SCENE_SCRIPT_HEADER) {
            return Err("the script does not start with the three SPDX lines".to_owned());
        }
        if let Some((at, _)) = js
            .char_indices()
            .find(|(_, c)| ('\u{0E00}'..='\u{0E7F}').contains(c))
        {
            let line = js[..at].matches('\n').count() + 1;
            return Err(format!("the script has Thai text on line {line}"));
        }
        Ok(())
    }

    /// j2: no network, no randomness, and no markup or code built from strings.
    fn check_script_safety(js: &str) -> Result<(), String> {
        for name in [
            "fetch",
            "XMLHttpRequest",
            "WebSocket",
            "EventSource",
            "sendBeacon",
            "Math.random",
            "innerHTML",
            "insertAdjacentHTML",
            "eval",
            "Function(",
        ] {
            if let Some(at) = js.find(name) {
                let line = js[..at].matches('\n').count() + 1;
                return Err(format!("the script uses `{name}` on line {line}"));
            }
        }
        Ok(())
    }

    /// g1: the small card about pairing with the server's own reports names the free option and says what
    /// it is not.
    fn check_pair(page: &str, not_an_anticheat: &str) -> Result<(), String> {
        let card = element(page, "data-pair", "</div>")?;
        for words in ["Nakara Guard", not_an_anticheat] {
            if !squash(card).contains(words) {
                return Err(format!("the card does not say `{words}`"));
            }
        }
        check_words(card)
    }

    #[test]
    fn each_page_has_the_time_slabs_figure_and_its_words_stand_without_script() {
        for (page, example) in [(PAGES[0], "ข้อมูลตัวอย่าง"), (PAGES[1], "Example data")]
        {
            let text = read(page);
            check_slabs(&text, example).unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let figure = slabs_figure(&text).unwrap();
            check_words(figure).unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let script = opening_tags(&text).into_iter().any(|tag| {
                tag.starts_with("<script")
                    && attribute_value(tag, "type").as_deref() == Some("module")
                    && attribute_value(tag, "src").is_some_and(|src| src.ends_with("slabs.js"))
            });
            assert!(script, "{page}: no module script tag for slabs.js");
        }
    }

    #[test]
    fn both_pages_show_the_same_example_scan() {
        let facts = |page: &str| {
            let text = read(page);
            let figure = slabs_figure(&text).unwrap().to_owned();
            let days: Vec<Vec<f64>> = attr_values(&figure, "data-traces")
                .iter()
                .map(|value| trace_days(value).unwrap())
                .collect();
            let root = tag_with(&text, "data-slabs").unwrap().to_owned();
            (
                data_msg_names(&root),
                attr_values(&figure, "data-days"),
                days,
                attr_values(&figure, "data-traces-when"),
            )
        };
        let thai = facts(PAGES[0]);
        assert_eq!(thai, facts(PAGES[1]));
        for name in [
            "admin",
            "ago",
            "beyond",
            "days",
            "deleted",
            "end",
            "found",
            "gone",
            "here",
            "none",
            "restore",
            "today",
            "unmeasured",
            "none-one",
            "yesterday",
        ] {
            assert!(thai.0.contains(&format!("data-msg-{name}")), "no {name}");
        }
        assert_eq!(thai.3, ["deleted"], "one source notes the deletion");
    }

    #[test]
    fn the_scene_scripts_have_their_header_and_nothing_from_outside() {
        for path in ["site/slabs.js", "site/trace-scene.js"] {
            let js = read(path);
            check_script_header(&js).unwrap_or_else(|reason| panic!("{path}: {reason}"));
            check_script_safety(&js).unwrap_or_else(|reason| panic!("{path}: {reason}"));
        }
        assert!(read("site/slabs.js").contains("prefers-reduced-motion"));
        let scene = read("site/trace-scene.js");
        for name in [
            "IntersectionObserver",
            "visibilitychange",
            "requestAnimationFrame",
        ] {
            assert!(scene.contains(name), "trace-scene.js never uses `{name}`");
        }
    }

    #[test]
    fn each_page_says_to_read_the_report_beside_the_servers_own() {
        for (page, not_an_anticheat) in [
            (PAGES[0], "Guard ไม่ใช่ anticheat"),
            (PAGES[1], "It is not an anti-cheat"),
        ] {
            check_pair(&read(page), not_an_anticheat)
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
        }
    }

    #[test]
    fn both_pages_name_the_games_and_keep_sixm_in_the_lab() {
        for (page, other_games, study_only, other_row) in [
            (PAGES[0], "เกมอื่น", "เพื่อการศึกษาเท่านั้น", "ยังไม่ได้ตรวจ"),
            (PAGES[1], "Other games", "for study only", "Not checked"),
        ] {
            let text = read(page);
            assert!(
                !text.contains("Sends reports"),
                "{page}: still says `Sends reports`"
            );
            let games_tag =
                tag_with_class(&text, "games").unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let games = element_from(&text, games_tag, "</div>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let links = anchors(games);
            for label in ["Legacy", "Enhanced"] {
                let Some((tag, _)) = links.iter().find(|(_, text)| text == label) else {
                    panic!("{page}: no `{label}` link in the games element");
                };
                assert_eq!(
                    attribute_value(tag, "href").as_deref(),
                    Some("https://fivem.net/"),
                    "{page}: the `{label}` link does not point to FiveM"
                );
                assert_eq!(
                    attribute_value(tag, "rel").as_deref(),
                    Some("noopener"),
                    "{page}: the `{label}` link has no rel=noopener"
                );
            }
            let Some((sixm_tag, _)) = links
                .iter()
                .find(|(_, text)| text.contains("SixM") && text.contains("VI:MP"))
            else {
                panic!("{page}: no SixM group link in the games element");
            };
            assert_eq!(
                attribute_value(sixm_tag, "href").as_deref(),
                Some("#lab"),
                "{page}: the SixM group does not link to the lab"
            );
            let lab_tag = tag_with_value(&text, "id", "lab")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let lab = element_from(&text, lab_tag, "</aside>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert!(
                squash(lab).contains(study_only),
                "{page}: the lab does not say `{study_only}`"
            );
            for href in attr_values(&text, "href") {
                let lower = href.to_lowercase();
                for banned in ["vi:mp", "vi-mp", "vimp", "sixm"] {
                    assert!(
                        !lower.contains(banned),
                        "{page}: href `{href}` points to a VI:MP host or repository"
                    );
                }
            }
            let games_tag = tag_with_value(&text, "id", "games")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let section = element_from(&text, games_tag, "</section>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let table = element_from(section, "<table>", "</table>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let row = table
                .split("<tr")
                .skip(1)
                .map(|row| &row[..row.find("</tr>").unwrap_or(row.len())])
                .find(|row| squash(row).contains(other_games))
                .unwrap_or_else(|| panic!("{page}: no row for other games"));
            assert!(
                squash(row).contains(other_row),
                "{page}: the row for other games does not say `{other_row}`"
            );
        }
    }

    #[test]
    fn each_page_ends_the_report_with_a_person_deciding() {
        for (page, line) in [(PAGES[0], SCENE_LAST_TH), (PAGES[1], SCENE_LAST_EN)] {
            assert!(squash(&read(page)).contains(line), "{page}: no `{line}`");
        }
    }

    #[test]
    fn nothing_is_left_of_the_old_sample_and_scan_scene() {
        for path in ["site/scan.js", "site/specimen.js"] {
            assert!(!site_root().join(path).exists(), "{path} is still there");
        }
        for path in [
            PAGES[0],
            PAGES[1],
            "site/styles.css",
            "site/motion.js",
            "site/slabs.js",
        ] {
            let text = read(path);
            for word in ["specimen", "scan.js", "data-scan", ".scan-"] {
                assert!(!text.contains(word), "{path} still says `{word}`");
            }
        }
    }

    #[test]
    fn a_broken_figure_script_or_section_fails_its_check() {
        let page = read(PAGES[1]);
        let shown = page.replacen("data-slabs-play hidden", "data-slabs-play", 1);
        assert!(
            check_slabs(&shown, "Example data")
                .unwrap_err()
                .contains("data-slabs-play")
        );
        let short = page.replacen("data-lane=\"evtx\"", "data-lane=\"other\"", 1);
        assert!(
            check_slabs(&short, "Example data")
                .unwrap_err()
                .contains("five sources")
        );
        let late = page.replacen("data-days=\"24\"", "data-days=\"2\"", 1);
        assert!(
            check_slabs(&late, "Example data")
                .unwrap_err()
                .contains("older")
        );
        assert!(check_words("สะอาด").unwrap_err().contains("สะอาด"));
        assert!(
            check_script_safety("a;\nfetch('/x')")
                .unwrap_err()
                .contains("line 2")
        );
        assert!(check_script_header("// x").is_err());
        let silent = page.replacen("It is not an anti-cheat", "It is", 1);
        assert_ne!(
            silent, page,
            "the card no longer carries the words to remove"
        );
        let reason = check_pair(&silent, "It is not an anti-cheat").unwrap_err();
        assert!(reason.contains("It is not an anti-cheat"), "{reason}");
    }

    #[test]
    fn both_pages_load_motion_and_only_the_support_button_repeats() {
        for page in PAGES {
            let loads = opening_tags(&read(page)).into_iter().any(|tag| {
                tag.starts_with("<script")
                    && attribute_value(tag, "src").is_some_and(|src| src.ends_with("motion.js"))
            });
            assert!(loads, "{page}: no script tag for motion.js");
        }
        let css = read("site/styles.css");
        assert!(
            css.contains("infinite"),
            "no repeating rule: the check below reads nothing"
        );
        assert_eq!(wrong_loops(&css), Vec::<String>::new());
    }

    /// The selectors of repeating motion that is not the support button's, or that a reader who asked for
    /// reduced motion would still see (ADR 0045, amendment of 2026-12-27).
    fn wrong_loops(css: &str) -> Vec<String> {
        let mut plain = String::new();
        let mut rest = css;
        while let Some(start) = rest.find("/*") {
            plain.push_str(&rest[..start]);
            rest = rest[start..]
                .split_once("*/")
                .map_or("", |(_, after)| after);
        }
        plain.push_str(rest);

        let mut wrong = Vec::new();
        let mut open: Vec<String> = Vec::new();
        let mut text = String::new();
        for c in plain.chars() {
            match c {
                '{' => open.push(squash(&std::mem::take(&mut text))),
                '}' => {
                    let selector = open.pop().unwrap_or_default();
                    let calm = open
                        .iter()
                        .any(|rule| squash(rule).contains("prefers-reduced-motion:no-preference"));
                    let body = std::mem::take(&mut text);
                    if body.contains("infinite") && !(calm && names_only_buttons(&selector)) {
                        wrong.push(selector);
                    }
                }
                _ => text.push(c),
            }
        }
        wrong
    }

    /// True when every selector of the list starts at the support button or at a buy button.
    fn names_only_buttons(selector: &str) -> bool {
        let mut depth = 0_usize;
        selector
            .split(|c: char| {
                match c {
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                c == ',' && depth == 0
            })
            .map(str::trim)
            .all(|part| part.starts_with(".sup-btn") || part.starts_with(".btn.primary[data-pack]"))
    }

    #[test]
    fn a_loop_outside_the_support_button_is_reported() {
        let sheet = |selector: &str| {
            format!(
                "@media(prefers-reduced-motion:no-preference){{/* a */{selector}{{animation:a 1s infinite}}}}"
            )
        };
        let none = Vec::<String>::new();
        assert_eq!(wrong_loops(&sheet(".sup-btn:not(:hover,.x) .ln")), none);
        assert_eq!(wrong_loops(&sheet(".btn.primary[data-pack]::after")), none);
        for wrong in [".cl", ".sup-btn,.cl"] {
            assert_eq!(wrong_loops(&sheet(wrong)), vec![wrong.to_owned()]);
        }
        assert_eq!(
            wrong_loops(".sup-btn{animation:a 1s infinite}"),
            vec![".sup-btn".to_owned()]
        );
    }

    #[test]
    fn each_ticket_row_is_promised_by_the_cards_of_the_ticked_packs_only() {
        for (page, words) in [
            (SUPPORT_PAGES[0], ["ยศ", "ชื่อ", "ลิงก์"]),
            (SUPPORT_PAGES[1], ["role", "name", "link"]),
        ] {
            let text = read(page);
            let after = |start: &str, end: &str| -> Vec<String> {
                text.split(start)
                    .skip(1)
                    .filter_map(|rest| rest.split_once(end).map(|(inner, _)| strip_tags(inner)))
                    .collect()
            };
            let rows = after("<div class=\"tk-row", "</b>");
            let cards = after("<div class=\"pack\">", "</ul>");
            assert_eq!((rows.len(), cards.len()), (3, 3), "{page}");
            for (row, word) in words.iter().enumerate() {
                assert!(
                    rows[row].contains(word),
                    "{page}: row {row} says no `{word}`"
                );
                for (pack, card) in cards.iter().enumerate() {
                    assert_eq!(card.contains(word), row <= pack, "{page}: {pack} `{word}`");
                }
            }
            // The tabs need the script, so the script shows them.
            assert!(
                text.contains("<div class=\"tk-tabs\" hidden>"),
                "{page}: tabs"
            );
        }
    }

    /// Every page of the site, as a path from the repository's root.
    fn site_pages(dir: &str) -> Vec<String> {
        let mut pages = Vec::new();
        for entry in std::fs::read_dir(site_root().join(dir)).expect("the site directory") {
            let entry = entry.expect("a directory entry");
            let path = format!("{dir}/{}", entry.file_name().to_string_lossy());
            if entry.path().is_dir() {
                pages.extend(site_pages(&path));
            } else if path.ends_with("/index.html") {
                pages.push(path);
            }
        }
        pages.sort();
        pages
    }

    /// Where a relative link on `page` leads, from the repository's root.
    fn resolved(page: &str, link: &str) -> String {
        let mut parts: Vec<&str> = page.split('/').collect();
        parts.pop();
        for part in link.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                name => parts.push(name),
            }
        }
        parts.join("/")
    }

    #[test]
    fn every_page_has_one_support_button_in_its_own_language() {
        let pages = site_pages("site");
        assert!(pages.len() >= 9, "only {} pages found", pages.len());
        for page in &pages {
            let text = read(page);
            assert_eq!(text.matches("class=\"sup-btn\"").count(), 1, "{page}");
            let header = element_from(&text, "<header class=\"top\">", "</header>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let tag = tag_with_class(header, "sup-btn")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let button = element_from(header, tag, "</a>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let (label, support) = if page.starts_with("site/en/") {
                ("Support", "site/en/support")
            } else {
                ("สนับสนุน", "site/support")
            };
            assert_eq!(squash(&strip_tags(button)), label, "{page}");
            let href = attribute_value(tag, "href").unwrap_or_default();
            assert_eq!(resolved(page, &href), support, "{page}: {href}");
            assert_eq!(
                attribute_value(tag, "aria-current").as_deref() == Some("page"),
                *page == format!("{support}/index.html"),
                "{page}: aria-current"
            );

            let scripts: Vec<&str> = opening_tags(&text)
                .into_iter()
                .filter(|tag| tag.starts_with("<script") && tag.contains("support-fx.js"))
                .collect();
            assert_eq!(scripts.len(), 1, "{page}: support-fx.js");
            assert!(has_attribute(scripts[0], "defer"), "{page}: not deferred");
            let src = attribute_value(scripts[0], "src").unwrap_or_default();
            assert_eq!(resolved(page, &src), "site/support-fx.js", "{page}: {src}");
        }
    }

    #[test]
    fn the_support_button_script_is_plain_and_makes_no_request() {
        let js = read("site/support-fx.js");
        check_script_header(&js).unwrap_or_else(|reason| panic!("site/support-fx.js: {reason}"));
        check_script_safety(&js).unwrap_or_else(|reason| panic!("site/support-fx.js: {reason}"));
    }

    #[test]
    fn the_pack_ticket_says_what_the_cards_say_and_starts_on_the_first() {
        for page in SUPPORT_PAGES {
            let text = read(page);
            let tabs: Vec<&str> = opening_tags(&text)
                .into_iter()
                .filter(|tag| has_attribute(tag, "data-name"))
                .collect();
            assert_eq!(tabs.len(), SUPPORT_PACKS.len(), "{page}");
            for (index, (tab, (_, name, price))) in tabs.iter().zip(SUPPORT_PACKS).enumerate() {
                let value = |attr| attribute_value(tab, attr).unwrap_or_default();
                assert_eq!(value("data-name"), name, "{page}");
                assert_eq!(value("data-price"), price, "{page}");
                assert_eq!(value("aria-pressed"), (index == 0).to_string(), "{page}");
            }

            let ticket = tag_with(&text, "data-yes").unwrap_or_else(|r| panic!("{page}: {r}"));
            let yes = attribute_value(ticket, "data-yes").unwrap_or_default();
            let no = attribute_value(ticket, "data-no").unwrap_or_default();
            assert!(!yes.is_empty() && !no.is_empty() && yes != no, "{page}");
            let said: Vec<&str> = text
                .split("<span class=\"sr\">")
                .skip(1)
                .filter_map(|rest| rest.split_once("</span>").map(|(word, _)| word))
                .collect();
            assert_eq!(said, [yes.as_str(), no.as_str(), no.as_str()], "{page}");
            assert_eq!(text.matches("class=\"tk-row is-in\"").count(), 1, "{page}");
            let (_, name, price) = SUPPORT_PACKS[0];
            let head = format!("<span data-role>{name}</span><span data-price>{price}</span>");
            assert!(
                text.contains(&head),
                "{page}: the ticket does not start on {name}"
            );
        }
    }

    #[test]
    fn a_word_inside_a_quoted_attribute_value_is_not_a_hidden_attribute() {
        // The second label also has a space after the word: a scan that ignores quotes takes that
        // whitespace for an attribute boundary.
        for label in ["x hidden", "x hidden "] {
            let tag = format!("<input type=\"range\" aria-label=\"{label}\">");
            assert!(!has_attribute(&tag, "hidden"), "{label}");
        }
        assert!(has_attribute("<input hidden>", "hidden"));
    }

    const SUPPORT_PAGES: [&str; 2] = ["site/support/index.html", "site/en/support/index.html"];
    const SUPPORT_TOKEN: &str = "13ddo-d6f811566c9a23d9f11ac9f647987251e4cb3a82";
    const SUPPORT_PACKS: [(&str, &str, &str); 3] = [
        ("7915513", "Supporter", "$4.99"),
        ("7915514", "Supporter Plus", "$9.99"),
        ("7915515", "Server Supporter", "$19.99"),
    ];

    /// One pack's button and card: its id, type, disabled state, aria-label, h3 name and price.
    fn check_support_pack(page: &str, text: &str, button: &str, id: &str, name: &str, price: &str) {
        assert_eq!(
            attribute_value(button, "data-pack").as_deref(),
            Some(id),
            "{page}"
        );
        assert_eq!(
            attribute_value(button, "type").as_deref(),
            Some("button"),
            "{page}: pack {id} is not type=button"
        );
        assert!(
            has_attribute(button, "disabled"),
            "{page}: pack {id} button is enabled"
        );
        assert!(
            attribute_value(button, "aria-label")
                .is_some_and(|label| label.contains(name) && label.contains(price)),
            "{page}: pack {id} aria-label does not name its pack and price"
        );
        let button_at = text
            .find(button)
            .unwrap_or_else(|| panic!("{page}: pack {id} button is not in the page"));
        let before = &text[..button_at];
        let h3_at = before
            .rfind("<h3>")
            .unwrap_or_else(|| panic!("{page}: pack {id} has no h3 before its button"));
        let card = &text[h3_at..button_at + button.len()];
        let (h3_body, _) = card
            .strip_prefix("<h3>")
            .and_then(|rest| rest.split_once("</h3>"))
            .unwrap_or_else(|| panic!("{page}: pack {id} card has no h3"));
        assert_eq!(
            strip_tags(h3_body),
            name,
            "{page}: pack {id} h3 is not `{name}`"
        );
        let (strong_body, _) = card
            .split_once("<strong>")
            .and_then(|(_, rest)| rest.split_once("</strong>"))
            .unwrap_or_else(|| panic!("{page}: pack {id} card has no strong price"));
        assert_eq!(
            strip_tags(strong_body),
            price,
            "{page}: pack {id} price is not `{price}`"
        );
    }

    fn support_ask_dialog(text: &str) -> Result<&str, String> {
        let tag = tag_with_value(text, "id", "support-ask")?;
        if attribute_value(tag, "aria-labelledby").as_deref() != Some("support-ask-title") {
            return Err("the dialog is not labelled by `support-ask-title`".to_owned());
        }
        element_from(text, tag, "</dialog>")
    }

    /// The login fork dialog: its title, the intro and link-error paragraphs and the three buttons.
    fn check_support_ask(text: &str, title: &str, labels: [&str; 3]) -> Result<(), String> {
        let dialog = support_ask_dialog(text)?;
        let title_tag = tag_with_value(dialog, "id", "support-ask-title")?;
        if !title_tag.starts_with("<h2") {
            return Err("`support-ask-title` is not an h2".to_owned());
        }
        let shown = squash(&strip_tags(element_from(dialog, title_tag, "</h2>")?));
        if shown != title {
            return Err(format!("the dialog title is `{shown}`, not `{title}`"));
        }
        if opening_tags(dialog)
            .into_iter()
            .filter(|tag| tag.starts_with("<p"))
            .count()
            != 2
        {
            return Err("the dialog does not have the intro and link-error paragraphs".to_owned());
        }
        let buttons = opening_tags(dialog)
            .into_iter()
            .filter(|tag| tag.starts_with("<button"))
            .count();
        if buttons != 3 {
            return Err(format!("the dialog has {buttons} buttons, not 3"));
        }
        for (hook, label) in [
            ("data-ask-role", labels[0]),
            ("data-ask-pay", labels[1]),
            ("data-ask-close", labels[2]),
        ] {
            let button = tag_with(dialog, hook)?;
            if !button.starts_with("<button") {
                return Err(format!("`{hook}` is not a button"));
            }
            if attribute_value(button, "type").as_deref() != Some("button") {
                return Err(format!("`{hook}` is not type=button"));
            }
            let body = element_from(dialog, button, "</button>")?;
            if squash(&strip_tags(body)) != label {
                return Err(format!("`{hook}` does not say `{label}`"));
            }
        }
        for (hook, class) in [("data-ask-role", "primary"), ("data-ask-pay", "secondary")] {
            let button = tag_with(dialog, hook)?;
            if !attribute_value(button, "class")
                .is_some_and(|classes| classes.split_whitespace().any(|name| name == class))
            {
                return Err(format!("`{hook}` has no `{class}` class"));
            }
        }
        Ok(())
    }

    /// Both optional listing fields, hidden at the start, with their labels and limits.
    fn check_support_ask_fields(text: &str) -> Result<(), String> {
        let dialog = support_ask_dialog(text)?;
        for (hook, name, kind, maxlength, placeholder) in [
            ("data-ask-listing", "listing-name", "text", "60", None),
            (
                "data-ask-link",
                "listing-link",
                "url",
                "200",
                Some("https://"),
            ),
        ] {
            let wrapper = tag_with(dialog, hook)?;
            if !has_attribute(wrapper, "hidden") {
                return Err(format!("`{hook}` is not hidden at the start"));
            }
            let fieldset = element_from(dialog, wrapper, "</div>")?;
            let input = opening_tags(fieldset)
                .into_iter()
                .find(|tag| {
                    tag.starts_with("<input")
                        && attribute_value(tag, "name").as_deref() == Some(name)
                })
                .ok_or_else(|| format!("no input named `{name}`"))?;
            if attribute_value(input, "type").as_deref() != Some(kind) {
                return Err(format!("`{name}` is not type={kind}"));
            }
            if attribute_value(input, "maxlength").as_deref() != Some(maxlength) {
                return Err(format!("`{name}` maxlength is not {maxlength}"));
            }
            if attribute_value(input, "placeholder").as_deref() != placeholder {
                return Err(format!("`{name}` placeholder is not {placeholder:?}"));
            }
            let label = opening_tags(fieldset)
                .into_iter()
                .find(|tag| {
                    tag.starts_with("<label")
                        && attribute_value(tag, "for").as_deref() == Some(name)
                })
                .ok_or_else(|| format!("`{name}` has no label"))?;
            if squash(&strip_tags(element_from(fieldset, label, "</label>")?)).is_empty() {
                return Err(format!("`{name}` has an empty label"));
            }
        }
        Ok(())
    }

    /// `data-listing` on the listing packs, and both done paragraphs with the role one hidden.
    fn check_support_listing_and_done(text: &str) -> Result<(), String> {
        for (id, expected) in [
            ("7915513", None),
            ("7915514", Some("name")),
            ("7915515", Some("server")),
        ] {
            let button = tag_with_value(text, "data-pack", id)?;
            if attribute_value(button, "data-listing").as_deref() != expected {
                return Err(format!("pack {id}: data-listing is not {expected:?}"));
            }
        }
        let done_tag = tag_with_value(text, "id", "support-done")?;
        let done = element_from(text, done_tag, "</div>")?;
        let paragraphs = opening_tags(done)
            .into_iter()
            .filter(|tag| tag.starts_with("<p"))
            .count();
        if paragraphs != 2 {
            return Err(format!("#support-done has {paragraphs} paragraphs, not 2"));
        }
        let role_tag = tag_with(done, "data-done-role")?;
        if !role_tag.starts_with("<p") || !has_attribute(role_tag, "hidden") {
            return Err("`data-done-role` is not a hidden paragraph".to_owned());
        }
        let role = element_from(done, role_tag, "</p>")?;
        if !tag_with(role, "data-done-name")?.starts_with("<strong") {
            return Err("`data-done-name` is not a strong".to_owned());
        }
        let plain_tag = tag_with(done, "data-done-plain")?;
        if !plain_tag.starts_with("<p") || has_attribute(plain_tag, "hidden") {
            return Err("`data-done-plain` is not a visible paragraph".to_owned());
        }
        let plain = element_from(done, plain_tag, "</p>")?;
        if !plain.contains("<a ") || !plain.contains("lang=\"th\"") {
            return Err(
                "the plain thanks paragraph lost its Discord link or Thai label".to_owned(),
            );
        }
        Ok(())
    }

    /// The lost-pack message on `main`, the link-error line in the dialog, and the sentence that now ends
    /// the role paragraph, each the exact squashed text the language expects.
    fn check_support_lost_and_link_error(
        page: &str,
        lost: &str,
        error: &str,
        role_tail: &str,
    ) -> Result<(), String> {
        let text = read(page);
        let main = tag_with(&text, "data-support-open")?;
        if attribute_value(main, "data-msg-lost").as_deref() != Some(lost) {
            return Err("the lost-pack message is missing or wrong".to_owned());
        }
        let dialog = support_ask_dialog(&text)?;
        let error_tag = tag_with(dialog, "data-ask-link-error")?;
        if !error_tag.starts_with("<p")
            || attribute_value(error_tag, "id").as_deref() != Some("listing-link-error")
            || attribute_value(error_tag, "role").as_deref() != Some("alert")
            || !has_attribute(error_tag, "hidden")
        {
            return Err("the link-error line is not a hidden role=alert paragraph".to_owned());
        }
        let error_el = element_from(dialog, error_tag, "</p>")?;
        if squash(&strip_tags(error_el)) != error {
            return Err("the link-error line does not say what it must".to_owned());
        }
        let done_tag = tag_with_value(&text, "id", "support-done")?;
        let done = element_from(&text, done_tag, "</div>")?;
        let role_tag = tag_with(done, "data-done-role")?;
        let role = element_from(done, role_tag, "</p>")?;
        if !squash(&strip_tags(role)).ends_with(role_tail) {
            return Err("the role paragraph lost its new sentence".to_owned());
        }
        Ok(())
    }

    #[test]
    fn both_support_pages_warn_about_a_lost_pack_and_a_bad_link() {
        for (page, lost, error, role_tail) in [
            (
                SUPPORT_PAGES[0],
                "เชื่อม Discord แล้ว แต่แท็บนี้ไม่มีแพ็กที่คุณเลือกไว้ เลือกแพ็กอีกครั้ง",
                "ลิงก์ต้องขึ้นต้นด้วย https://",
                "ถ้ายังไม่ได้ยศ เข้า Discord กดปุ่ม \"รับยศ\" แล้วใส่เลขรายการในใบเสร็จ",
            ),
            (
                SUPPORT_PAGES[1],
                "Discord is connected, but this tab does not have the pack you chose. Choose a pack again",
                "The link must start with https://",
                "If the role has not arrived, join our Discord, press the \"รับยศ\" (Get role) button and enter the transaction ID from the receipt.",
            ),
        ] {
            check_support_lost_and_link_error(page, lost, error, role_tail)
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
        }
    }

    #[test]
    fn both_support_pages_offer_the_discord_role_before_paying() {
        const LOGIN: &str =
            "https://works-bot-edge-318165068499.us-central1.run.app/support/discord/start";
        for (page, page_id, title, labels) in [
            (
                SUPPORT_PAGES[0],
                "rongroi-th",
                "รับยศใน Discord ของเราด้วยไหม",
                ["รับยศด้วย Discord", "จ่ายอย่างเดียว", "ยกเลิก"],
            ),
            (
                SUPPORT_PAGES[1],
                "rongroi-en",
                "Do you want a role in our Discord?",
                ["Get the role with Discord", "Just pay", "Cancel"],
            ),
        ] {
            let text = read(page);
            let main = tag_with(&text, "data-support-open")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert_eq!(
                attribute_value(main, "data-login").as_deref(),
                Some(LOGIN),
                "{page}: data-login"
            );
            assert_eq!(
                attribute_value(main, "data-page").as_deref(),
                Some(page_id),
                "{page}: data-page"
            );
            let msg_role = attribute_value(main, "data-msg-role")
                .unwrap_or_else(|| panic!("{page}: no data-msg-role"));
            assert!(
                msg_role.contains("{name}"),
                "{page}: data-msg-role has no {{name}} placeholder"
            );
            for attr in ["data-msg-cancel", "data-msg-login-fail"] {
                assert!(
                    attribute_value(main, attr).is_some_and(|value| !value.is_empty()),
                    "{page}: `{attr}` is empty"
                );
            }
            check_support_ask(&text, title, labels)
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            check_support_ask_fields(&text).unwrap_or_else(|reason| panic!("{page}: {reason}"));
            check_support_listing_and_done(&text)
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
        }
    }

    #[test]
    fn both_support_pages_ship_open_with_the_same_three_packs() {
        let mut first_ids = None;
        for page in SUPPORT_PAGES {
            let text = read(page);
            let main = tag_with(&text, "data-support-open")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert_eq!(
                attribute_value(main, "id").as_deref(),
                Some("support"),
                "{page}"
            );
            assert_eq!(
                attribute_value(main, "data-support-open").as_deref(),
                Some("true"),
                "{page}: the shop must ship open"
            );
            assert_eq!(
                attribute_value(main, "data-source").as_deref(),
                Some("rongroi"),
                "{page}"
            );
            assert_eq!(
                attribute_value(main, "data-token").as_deref(),
                Some(SUPPORT_TOKEN),
                "{page}"
            );
            for attr in ["data-msg-wait", "data-msg-fail"] {
                assert!(
                    attribute_value(main, attr).is_some_and(|value| !value.is_empty()),
                    "{page}: `{attr}` is empty"
                );
            }

            assert!(
                !text.to_lowercase().contains("noindex"),
                "{page}: an open page must not carry robots noindex"
            );

            let buttons: Vec<&str> = opening_tags(&text)
                .into_iter()
                .filter(|tag| tag.starts_with("<button") && has_attribute(tag, "data-pack"))
                .collect();
            assert_eq!(buttons.len(), SUPPORT_PACKS.len(), "{page}");
            let mut ids = Vec::new();
            for (button, (id, name, price)) in buttons.iter().zip(SUPPORT_PACKS) {
                check_support_pack(page, &text, button, id, name, price);
                ids.push(id.to_owned());
            }
            if let Some(first) = &first_ids {
                assert_eq!(first, &ids, "{page}: pack ids differ between languages");
            } else {
                first_ids = Some(ids);
            }

            let loads_support = opening_tags(&text).into_iter().any(|tag| {
                tag.starts_with("<script")
                    && attribute_value(tag, "src").is_some_and(|src| src.ends_with("support.js"))
                    && has_attribute(tag, "defer")
            });
            assert!(loads_support, "{page}: no deferred support.js script");

            assert!(
                !text.to_lowercase().contains("donate"),
                "{page}: says `donate`"
            );
            assert!(!text.contains("บริจาค"), "{page}: says `บริจาค`");
            assert!(
                !text.to_lowercase().contains("ticket"),
                "{page}: says `ticket`"
            );
        }
    }

    #[test]
    fn both_support_pages_keep_the_hidden_closed_notice_and_status_before_the_packs() {
        for page in SUPPORT_PAGES {
            let text = read(page);
            let closed = tag_with(&text, "data-support-closed")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert!(
                attribute_value(closed, "class")
                    .is_some_and(|classes| classes.split_whitespace().any(|c| c == "note")),
                "{page}: the closed notice has no note class"
            );
            assert!(
                has_attribute(closed, "hidden"),
                "{page}: the closed notice is not hidden"
            );
            let status = tag_with_value(&text, "id", "support-status")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert!(
                !has_attribute(status, "hidden"),
                "{page}: #support-status is hidden"
            );
            assert_eq!(
                attribute_value(status, "role").as_deref(),
                Some("status"),
                "{page}: #support-status has no role=status"
            );
            assert_eq!(
                attribute_value(status, "aria-live").as_deref(),
                Some("polite"),
                "{page}: #support-status has no aria-live=polite"
            );
            let status_el = element_from(&text, status, "</p>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert_eq!(
                status_el,
                format!("{status}</p>"),
                "{page}: #support-status does not start empty"
            );
            let done = tag_with_value(&text, "id", "support-done")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            assert!(
                has_attribute(done, "hidden"),
                "{page}: #support-done is not hidden"
            );
            assert_eq!(
                attribute_value(done, "tabindex").as_deref(),
                Some("-1"),
                "{page}: #support-done has no tabindex=-1"
            );
            let first_button = opening_tags(&text)
                .into_iter()
                .find(|tag| tag.starts_with("<button") && has_attribute(tag, "data-pack"))
                .unwrap_or_else(|| panic!("{page}: no data-pack button"));
            let button_at = text.find(first_button).unwrap();
            assert!(
                text.find(status).unwrap() < button_at,
                "{page}: #support-status comes after the first pack"
            );
            assert!(
                text.find(done).unwrap() < button_at,
                "{page}: #support-done comes after the first pack"
            );
        }
    }

    #[test]
    fn both_support_pages_say_they_contact_the_bot_and_discord() {
        for (page, sentence, no_tracker) in [
            (
                SUPPORT_PAGES[0],
                "หน้านี้ติดต่อ Tebex เมื่อคุณซื้อ และติดต่อบอทของเรากับ Discord เมื่อคุณเลือกรับยศ",
                "หน้านี้ไม่มี tracker ไม่มี cookie",
            ),
            (
                SUPPORT_PAGES[1],
                "This page contacts Tebex when you buy, and our bot and Discord when you choose the role",
                "This page has no tracker and no cookie",
            ),
        ] {
            let text = read(page);
            assert!(
                text.contains(&format!("<li>{sentence}</li>")),
                "{page}: no list item says `{sentence}`"
            );
            let footer = element_from(&text, "<footer>", "</footer>")
                .unwrap_or_else(|reason| panic!("{page}: {reason}"));
            let footer_text = squash(&strip_tags(footer));
            let sentence_at = footer_text
                .find(sentence)
                .unwrap_or_else(|| panic!("{page}: footer does not say `{sentence}`"));
            let no_tracker_at = footer_text
                .find(no_tracker)
                .unwrap_or_else(|| panic!("{page}: footer does not say `{no_tracker}`"));
            assert!(
                no_tracker_at < sentence_at,
                "{page}: footer puts `{no_tracker}` after the contact sentence"
            );
        }
    }

    #[test]
    fn both_support_pages_are_in_the_sitemap() {
        let sitemap = read("site/sitemap.xml");
        for page in [
            "https://aeterna.github.io/aeterna-rongroi/support/",
            "https://aeterna.github.io/aeterna-rongroi/en/support/",
        ] {
            let entry = sitemap
                .split("<url>")
                .find(|entry| entry.contains(&format!("<loc>{page}</loc>")))
                .unwrap_or_else(|| panic!("sitemap has no {page}"));
            for (lang, href) in [
                ("th", "https://aeterna.github.io/aeterna-rongroi/support/"),
                (
                    "en",
                    "https://aeterna.github.io/aeterna-rongroi/en/support/",
                ),
            ] {
                assert!(
                    entry.contains(&format!(
                        "<xhtml:link rel=\"alternate\" hreflang=\"{lang}\" href=\"{href}\"/>"
                    )),
                    "{page}: no hreflang `{lang}` link"
                );
            }
        }
    }

    #[test]
    fn the_support_script_has_the_shared_header() {
        let js = read("site/support.js");
        check_script_header(&js).unwrap_or_else(|reason| panic!("site/support.js: {reason}"));
    }

    #[test]
    fn both_home_pages_link_to_support() {
        for (page, label) in [(PAGES[0], "สนับสนุน"), (PAGES[1], "Support")] {
            let text = read(page);
            let links = anchors(&text);
            assert!(
                links.iter().any(|(tag, words)| {
                    attribute_value(tag, "href").as_deref() == Some("support/") && words == label
                }),
                "{page}: no `{label}` link to support/"
            );
        }
    }
}
