//! design.md against static/style.css: the same tokens, every contrast ratio
//! worked out again and high enough, and the rules on type, shape and
//! decoration kept.

use std::collections::{BTreeMap, BTreeSet};

const CSS: &str = include_str!("../../static/style.css");
const DESIGN: &str = include_str!("../../design.md");

/// Lightness (0 to 1), chroma and hue in degrees.
type Oklch = (f64, f64, f64);

/// The numbers in an `oklch(48% 0.19 258)`.
fn oklch(value: &str) -> Option<Oklch> {
    let inner = value.strip_prefix("oklch(")?.strip_suffix(')')?;
    let mut n = inner
        .split_whitespace()
        .map(|n| n.trim_end_matches('%').parse::<f64>().unwrap());
    let colour = (n.next()? / 100.0, n.next()?, n.next()?);
    n.next().is_none().then_some(colour)
}

/// `--color-<name>` to its OKLCH value, as written and as numbers.
fn tokens() -> BTreeMap<&'static str, (&'static str, Oklch)> {
    colours(CSS.split_once(DARK).unwrap().0)
}

const DARK: &str = "@media screen and (prefers-color-scheme: dark)";

fn colours(css: &'static str) -> BTreeMap<&'static str, (&'static str, Oklch)> {
    css.lines()
        .filter_map(|l| l.trim().strip_prefix("--color-"))
        .filter_map(|l| l.split_once(':'))
        .map(|(name, value)| {
            let value = value.split(';').next().unwrap().trim();
            let colour =
                oklch(value).unwrap_or_else(|| panic!("--color-{name} isn't oklch(): {value}"));
            (name, (value, colour))
        })
        .collect()
}

/// The colour as a screen shows it: 8-bit sRGB.
/// <https://bottosson.github.io/posts/oklab/>
fn srgb((l, c, h): Oklch) -> [u8; 3] {
    let (a, b) = (c * h.to_radians().cos(), c * h.to_radians().sin());
    let l_ = (l + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
    let m_ = (l - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
    let s_ = (l - 0.089_484_177_5 * a - 1.291_485_548_0 * b).powi(3);
    [
        4.076_741_662_1 * l_ - 3.307_711_591_3 * m_ + 0.230_969_929_2 * s_,
        -1.268_438_004_6 * l_ + 2.609_757_401_1 * m_ - 0.341_319_396_5 * s_,
        -0.004_196_086_3 * l_ - 0.703_418_614_7 * m_ + 1.707_614_701_0 * s_,
    ]
    .map(|x| {
        let x = x.clamp(0.0, 1.0);
        let e = if x <= 0.003_130_8 {
            12.92 * x
        } else {
            1.055 * x.powf(1.0 / 2.4) - 0.055
        };
        (e * 255.0).round() as u8
    })
}

/// WCAG 2 relative luminance.
fn luminance(rgb: [u8; 3]) -> f64 {
    let [r, g, b] = rgb.map(|v| {
        let v = f64::from(v) / 255.0;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn contrast(a: Oklch, b: Oklch) -> f64 {
    let (a, b) = (luminance(srgb(a)), luminance(srgb(b)));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// The cells of each table row that has four.
fn rows() -> impl Iterator<Item = [&'static str; 4]> {
    DESIGN.lines().filter_map(|l| {
        let cells: Vec<&str> = l
            .strip_prefix("| ")?
            .strip_suffix(" |")?
            .split(" | ")
            .collect();
        cells.try_into().ok()
    })
}

#[test]
fn the_contrast_maths_is_right() {
    let (black, white) = ((0.0, 0.0, 0.0), (1.0, 0.0, 0.0));
    assert_eq!(srgb(white), [255; 3]);
    assert!((contrast(black, white) - 21.0).abs() < 0.001);
    // #777777 on white, the usual example of a near miss.
    let grey = (luminance([0x77; 3]) + 0.05).recip() * 1.05;
    assert!((grey - 4.48).abs() < 0.01, "{grey}");
}

#[test]
fn every_colour_is_in_the_design_as_the_stylesheet_has_it() {
    let tokens = tokens();
    let mut seen = Vec::new();
    for [names, values, hexes, _] in rows().filter(|r| r[0].starts_with("`--color-")) {
        let mut names = names.split(" / ").map(|n| n.trim_matches('`'));
        let first = names.next().unwrap().strip_prefix("--color-").unwrap();
        // `--color-ok` / `-tint` / `-rule`.
        let all: Vec<String> = std::iter::once(first.to_owned())
            .chain(names.map(|suffix| format!("{first}{suffix}")))
            .collect();
        let values: Vec<&str> = values.split(" / ").map(|v| v.trim_matches('`')).collect();
        let hexes: Vec<&str> = hexes.split(" / ").map(|v| v.trim_matches('`')).collect();
        assert_eq!(
            (values.len(), hexes.len()),
            (all.len(), all.len()),
            "{first}"
        );
        for ((name, value), hex) in all.iter().zip(values).zip(hexes) {
            let (css, colour) = tokens
                .get(name.as_str())
                .unwrap_or_else(|| panic!("--color-{name} isn't in static/style.css"));
            assert_eq!(value, *css, "--color-{name}");
            let [r, g, b] = srgb(*colour);
            assert_eq!(hex, format!("#{r:02x}{g:02x}{b:02x}"), "--color-{name}");
            seen.push(name.clone());
        }
    }
    for name in tokens.keys() {
        assert!(
            seen.iter().any(|s| s == name),
            "--color-{name} isn't in design.md"
        );
    }
}

#[test]
fn every_contrast_ratio_is_as_stated_and_enough() {
    let tokens = tokens();
    let (start, rest) = CSS.split_once(DARK).unwrap();
    let block = &CSS[start.len()..start.len() + DARK.len() + rest.find("\n}\n").unwrap() + 2];
    assert!(DESIGN.contains(block));
    let dark = colours(block);
    assert!(tokens.keys().eq(dark.keys()));
    let known = |names: &str| {
        let list: Vec<&'static str> = names
            .split(" / ")
            .filter_map(|n| tokens.get_key_value(n).map(|(k, _)| *k))
            .collect();
        (list.len() == names.split(" / ").count()).then_some(list)
    };
    let mut checked = 0;
    for [front, back, ratios, place] in rows() {
        let (Some(front), Some(back)) = (known(front), known(back)) else {
            continue;
        };
        let need = if place.contains("(3:1)") { 3.0 } else { 4.5 };
        let ratios: Vec<&str> = ratios.split(" / ").collect();
        assert_eq!(ratios.len(), front.len() * back.len(), "{place}");
        let pairs = front
            .iter()
            .flat_map(|f| back.iter().map(move |b| (*f, *b)));
        for ((f, b), stated) in pairs.zip(ratios) {
            let actual = contrast(tokens[f].1, tokens[b].1);
            assert_eq!(format!("{actual:.2}"), stated, "{f} on {b}");
            assert!(actual >= need, "{f} on {b} is {actual:.2}, needs {need}");
            let night = contrast(dark[f].1, dark[b].1);
            assert!(night >= need, "dark {f} on {b} is {night:.2}, needs {need}");
            checked += 1;
        }
    }
    assert!(checked >= 76, "only {checked} pairs read");
    assert!(
        declarations(block)
            .iter()
            .any(|(s, p, v)| s == ".bar-report" && p == "fill" && v == "var(--color-accent)"),
        "report chart bars need a contrasting dark-mode fill"
    );
    let bar_contrast = contrast(dark["accent"].1, dark["paper"].1);
    assert!(
        bar_contrast >= 3.0,
        "dark .bar-report contrast on paper is {bar_contrast:.2}, needs 3.0"
    );
}

/// The stylesheet without its comments.
fn css() -> String {
    let mut out = String::new();
    let mut rest = CSS;
    while let Some((before, after)) = rest.split_once("/*") {
        out.push_str(before);
        rest = after.split_once("*/").unwrap().1;
    }
    out + rest
}

/// Each declaration outside `:root`: its selector, property and value.
fn declarations(css: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for block in css.split('}') {
        // The innermost: what an @media holds comes after its own brace.
        let Some((selector, body)) = block.rsplit_once('{') else {
            continue;
        };
        let selector = selector.rsplit('{').next().unwrap().trim();
        for d in body.split(';').filter(|_| selector != ":root") {
            if let Some((property, value)) = d.split_once(':') {
                let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
                out.push((words(selector), words(property), words(value)));
            }
        }
    }
    out
}

#[test]
fn the_exported_tokens_are_the_stylesheets() {
    let start = CSS.find(":root {").unwrap();
    let root = &CSS[start..start + CSS[start..].find("\n}\n").unwrap() + 2];
    assert!(
        DESIGN.contains(&format!("```css\n{root}\n```")),
        "copy the :root block of static/style.css into design.md's tokens.css"
    );
}

/// What design.md says no page does.
#[test]
fn the_stylesheet_keeps_to_the_type_shape_and_decoration_rules() {
    let css = css();
    let all = declarations(&css);
    assert!(all.len() > 800, "only {} declarations read", all.len());
    for (selector, property, value) in &all {
        let at = format!("{selector} {{ {property}: {value} }}");
        let ok = match property.as_str() {
            "font-size" => value.starts_with("var(--text-"),
            "line-height" => value.starts_with("var(--lh-") || value == "1",
            "font-weight" if selector == "@font-face" => value == "100 900",
            "font-weight" => ["400", "500", "600"].contains(&value.as_str()),
            "font-style" => value == "normal",
            // No capitals, and no spaced-out letters.
            "text-transform" | "letter-spacing" | "text-shadow" | "filter" | "backdrop-filter" => {
                false
            }
            // What floats over the page, and the ring of a field in error.
            "box-shadow" => {
                value == "var(--shadow-md)" || value == "inset 0 0 0 1px var(--color-danger)"
            }
            // Drawn arrows: a drop-down's, where Safari has none of ours.
            "background" | "background-image" => {
                !value.contains("gradient(")
                    || selector.contains("select")
                    || selector == ".side-nav"
            }
            // Hairlines and the lines of a chevron.
            "border-left" | "border-right" | "border-left-width" => {
                ["0", "none"].contains(&value.as_str())
                    || value.starts_with("1px ")
                    || value.starts_with("1.5px ") && selector.contains("::")
            }
            // Nothing moves under the pointer.
            "transform" | "translate" | "scale" => !selector.contains(":hover"),
            _ => true,
        };
        assert!(ok, "design.md doesn't allow {at}");
        let colour = ["#", "rgb(", "rgba(", "hsl(", "hsla(", "oklab(", "color("];
        if value.contains("oklch(") {
            assert!(
                selector.starts_with(".report-theme-") && property == "--report",
                "{at}"
            );
        }
        assert!(
            !colour.iter().any(|c| value.contains(c)),
            "not a token: {at}"
        );
    }
}

/// The preview of a report has the colour that its download has, and white
/// text is readable on it.
#[test]
fn a_reports_preview_has_its_colour() {
    let css = css();
    let all = declarations(&css);
    for theme in keyring::executive::ReportTheme::ALL {
        let class = format!(".report-theme-{}", theme.slug());
        let is_it = |(s, p, _): &&(String, String, String)| *s == class && p == "--report";
        let (_, _, value) = all.iter().find(is_it).unwrap();
        let colour = oklch(value).unwrap();
        let [r, g, b] = srgb(colour);
        assert_eq!(
            format!("#{r:02x}{g:02x}{b:02x}"),
            theme.primary_hex(),
            "{class}"
        );
        assert!(contrast(colour, (1.0, 0.0, 0.0)) >= 4.5, "{class}");
    }
}

/// The documentation site has its own stylesheet, and the app's colours.
#[test]
fn the_documentation_site_has_the_apps_colours() {
    let site = include_str!("../../website/src/css/custom.css");
    let tokens = tokens();
    let mut seen = 0;
    for line in site
        .lines()
        .filter_map(|l| l.trim().strip_prefix("--color-"))
    {
        let (name, hex) = line.trim_end_matches(';').split_once(": ").unwrap();
        let (_, colour) = tokens
            .get(name)
            .unwrap_or_else(|| panic!("--color-{name} isn't one of the app's"));
        let [r, g, b] = srgb(*colour);
        assert_eq!(hex, format!("#{r:02x}{g:02x}{b:02x}"), "--color-{name}");
        seen += 1;
    }
    assert!(seen > 20, "only {seen} colours read");
    assert!(!site.contains("text-transform") && !site.contains("letter-spacing"));
}

#[test]
fn documentation_search_has_a_visible_edge() {
    let site = include_str!("../../website/src/css/custom.css");
    assert!(site.contains("--color-field-edge:"));
    assert!(site.contains("--ifm-navbar-search-input-background-color: var(--color-paper-2);"));
    assert!(
        declarations(site)
            .iter()
            .any(|(selector, property, value)| {
                selector == ".navbar .navbar__search-input"
                    && property == "border"
                    && value == "1px solid var(--color-field-edge)"
            })
    );
    let colours = tokens();
    for surface in ["paper-2", "chrome"] {
        assert!(contrast(colours["field-edge"].1, colours[surface].1) >= 3.0);
    }
}

/// Emails can't use the stylesheet, so they spell the same tokens out.
#[test]
fn emails_have_the_designs_colours_and_sizes() {
    let mail = include_str!("../../templates/notify/notice.html");
    let hexes = regex::Regex::new("#[0-9a-f]{6}").unwrap();
    let known: Vec<String> = tokens()
        .values()
        .map(|(_, colour)| {
            let [r, g, b] = srgb(*colour);
            format!("#{r:02x}{g:02x}{b:02x}")
        })
        .collect();
    let mut used = 0;
    for colour in hexes.find_iter(mail) {
        used += 1;
        assert!(
            known.iter().any(|k| k == colour.as_str()),
            "{} isn't a colour of the design's",
            colour.as_str()
        );
    }
    assert!(used > 5, "only {used} colours read");
    let sizes = regex::Regex::new(r"font-size:(\d+px);line-height:(\d+px)").unwrap();
    let ramp = ["12px 16px", "14px 20px", "20px 28px"];
    for s in sizes.captures_iter(mail) {
        let size = format!("{} {}", &s[1], &s[2]);
        assert!(ramp.contains(&size.as_str()), "{size} isn't in the ramp");
    }
    assert_eq!(
        mail.matches("font-size").count(),
        sizes.find_iter(mail).count()
    );
}

/// Every file under `dir` with one of these extensions, as one string.
fn sources(dir: &str, extensions: &[&str]) -> String {
    let mut out = String::new();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if extensions
                .iter()
                .any(|e| path.extension().is_some_and(|x| x == *e))
            {
                out.push_str(&std::fs::read_to_string(path).unwrap());
            }
        }
    }
    out
}

/// A class nobody uses is a rule nobody sees break.
#[test]
fn every_class_in_the_stylesheet_is_on_a_page() {
    let pages =
        sources("templates", &["html"]) + &sources("static", &["js"]) + &sources("src", &["rs"]);
    let name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let used: BTreeSet<&str> = pages.split(|c| !name(c)).collect();
    let css = css();
    let mut classes = 0;
    for block in css.split('}') {
        let Some((selectors, _)) = block.rsplit_once('{') else {
            continue;
        };
        for class in selectors.split('.').skip(1) {
            let class = &class[..class.find(|c| !name(c)).unwrap_or(class.len())];
            // Not `0.5rem` in a media query.
            if !class.starts_with(|c: char| c.is_ascii_alphabetic()) {
                continue;
            }
            classes += 1;
            // Made from a report's colour.
            let theme = class.strip_prefix("report-theme-");
            assert!(
                used.contains(class) || theme.is_some_and(|t| used.contains(t)),
                ".{class} is in static/style.css and on no page"
            );
        }
    }
    assert!(classes > 300, "only {classes} classes read");
}

#[test]
fn common_controls_and_statuses_keep_their_shape() {
    for rule in [
        "--control-h: 2.375rem;",
        "--space-field: 0.375rem;",
        "--text-metric: 2.375rem;",
        "--radius-field: 8px;",
    ] {
        assert!(CSS.contains(rule), "missing {rule}");
    }
    let css = css();
    let all = declarations(&css);
    for (selector, property, expected) in [
        (".badge", "border", "0"),
        (".badge-none", "padding-inline", "0"),
        (".filter-search", "min-width", "min(100%, 12rem)"),
        (".badge", "font-weight", "500"),
        (".score strong", "font-size", "var(--text-metric)"),
        ("tbody tr", "height", "2.75rem"),
        ("select", "padding-right", "var(--space-lg)"),
        (".filter-fields", "gap", "var(--space-sm)"),
    ] {
        assert!(
            all.iter()
                .any(|(s, p, v)| s == selector && p == property && v == expected),
            "{selector} needs {property} {expected}"
        );
    }
    // The global and list searches used to cancel the common field border.
    for field in [
        r#"input[type="search"]"#,
        r#"input[type="text"]"#,
        "select",
        "textarea",
    ] {
        assert!(
            all.iter().any(|(selector, property, value)| {
                selector.split(", ").any(|s| s == field)
                    && property == "border"
                    && value == "1px solid var(--color-field-edge)"
            }),
            "{field} needs the common field border"
        );
    }
    for (selector, property, value) in &all {
        if selector.contains(r#"input[type="search"]"#) && property.starts_with("border") {
            assert!(
                !matches!(value.as_str(), "0" | "none" | "transparent"),
                "{selector} removes the search border"
            );
        }
    }
    for name in tokens().keys() {
        assert!(
            css.contains(&format!("var(--color-{name})")),
            "unused colour {name}"
        );
    }
}
