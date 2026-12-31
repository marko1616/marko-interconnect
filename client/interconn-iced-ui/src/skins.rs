//! Themes are input data, not CSS. Both polarities are compiled before publication.
use super::{backend, theme::Palette};
use iced::Color;
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
const DEFAULT: &str = include_str!("../themes/workbench.json");
#[cfg(test)]
const INDUSTRIAL: &str = include_str!("../tests/fixtures/industrial.json");
#[cfg(test)]
const BLUE: &str = include_str!("../tests/fixtures/blueprint.json");
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum Pattern {
    #[default]
    None,
    Contours(f32, f32, f32),
    Grid(f32, f32),
}
#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub rail: f32,
    pub gap: f32,
    pub gutter: f32,
    pub radius: f32,
    pub button_radius: f32,
    pub hover_radius: f32,
    pub nav_radius: f32,
    pub signal: Color,
    pub action: Color,
    pub hover: Color,
    pub on_action: Color,
    pub rail_text: Color,
    pub dim: Color,
    pub raised: Color,
    pub over: Color,
    pub selected: Color,
    pub current: Color,
    pub marker: Color,
    pub bar: f32,
    pub chart: Color,
    pub chart_text: Color,
    pub chart_hint: Color,
    pub up: Color,
    pub down: Color,
    pub grid: Color,
    pub line: f32,
    pub wash: f32,
    pub map: Pattern,
    pub backdrop: Pattern,
    pub title: f32,
    pub metric: f32,
    pub strip: f32,
    pub hatch: bool,
    pub accents: [Color; 7],
    pub status: [Color; 5],
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice(pub String, String);
impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
struct Skin {
    original: Option<Value>,
    tuning: Vec<Adjust>,
    choice: Choice,
    pair: [Palette; 2],
    source: Option<Value>,
}
pub struct Library {
    pub language: crate::i18n::Language,
    pub reduced: bool,
    items: [Skin; 2],
    pub selected: Choice,
    pub warning: String,
}
fn color(s: &str) -> Result<Color, String> {
    let v = s
        .strip_prefix('#')
        .filter(|v| matches!(v.len(), 6 | 8) && v.is_ascii())
        .ok_or("expected #RRGGBB")?;
    let c = u32::from_str_radix(v, 16).map_err(|_| "invalid RGB")?;
    let [r, g, b, a] = if v.len() == 6 {
        (c << 8 | 255).to_be_bytes()
    } else {
        c.to_be_bytes()
    };
    Ok(Color::from_rgba8(r, g, b, a as f32 / 255.))
}
fn mix(a: Color, b: Color, t: f32) -> Color {
    Color::from_rgb(
        a.r + (b.r - a.r) * t,
        a.g + (b.g - a.g) * t,
        a.b + (b.b - a.b) * t,
    )
}
fn amount(x: &Value, min: f32, max: f32) -> Result<f32, String> {
    let n = x.as_f64().ok_or("missing numeric property")? as f32;
    if (min..=max).contains(&n) {
        Ok(n)
    } else {
        Err(format!("value outside {min}..{max}"))
    }
}
fn pattern(x: &Value) -> Result<Pattern, String> {
    let Some(v) = x["layers"].as_array().ok_or("invalid layers")?.first() else {
        return Ok(Pattern::None);
    };
    let a = amount(&v["opacity"], 0., 0.65)?;
    match v["kind"].as_str() {
        Some("contours") => Ok(Pattern::Contours(
            a,
            amount(&v["zoom"], 0.45, 6.)?,
            amount(&v["seed"], 0., 999999.)?,
        )),
        Some("grid") => Ok(Pattern::Grid(a, amount(&v["pitch"], 3., 80.)?)),
        _ => Err("Only grid / contours supported".into()),
    }
}
fn compile(t: &Value, dark: bool) -> Result<Palette, String> {
    let mut p = if dark {
        Palette::dark()
    } else {
        Palette::light()
    };
    let mode = &t["palette"][if dark { "dark" } else { "light" }];
    let shared = &t["palette"]["shared"];
    let get = |k: &str| {
        color(
            mode.get(k)
                .or_else(|| shared.get(k))
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Missing {k}"))?,
        )
    };
    let token = |v: &Value| {
        get(v
            .as_str()
            .and_then(|s| s.strip_prefix('$'))
            .ok_or("Expected $palette key")?)
    };
    let c = &t["components"];
    let n = &c["navItem"];
    let sel = &n["states"]["selected"];
    let h = &n["states"]["hover"];
    let primary = &c["primary"];
    let m = &t["metrics"];
    let plot = &c["plot"];
    let notice = &c["receipt"];
    let (bar, marker) = match sel.get("indicator") {
        None => (0., Color::TRANSPARENT),
        Some(i) => (amount(&i["width"], 1., 12.)?, token(&i["ink"])?),
    };
    p.sidebar_bg = token(&c["rail"]["fill"])?;
    p.canvas_bg = token(&c["workspace"]["fill"])?;
    p.card_bg = token(&c["panel"]["fill"])?;
    p.card_alt_bg = get("alt")?;
    p.border = token(&c["panel"]["stroke"])?;
    p.border_strong = get("edge")?;
    p.text_primary = token(&c["panel"]["ink"])?;
    p.text_secondary = get("muted")?;
    p.text_muted = p.text_secondary;
    p.primary = get("focus")?;
    p.primary_hover = p.primary;
    p.primary_soft = mix(p.card_bg, get("progress")?, 0.09);
    p.success = get("success")?;
    p.warning = get("warning")?;
    p.danger = get("failure")?;
    p.info_log = get("progress")?;
    p.success_soft = mix(p.card_bg, p.success, 0.08);
    p.warning_soft = mix(p.card_bg, p.warning, 0.09);
    p.danger_soft = mix(p.card_bg, p.danger, 0.10);
    let mut accents = [p.primary; 7];
    for (dest, key) in accents.iter_mut().zip([
        "pending",
        "applied",
        "unchanged",
        "partial",
        "failed",
        "restart",
        "unconfirmed",
    ]) {
        *dest = token(&notice["states"][key]["accent"])?
    }
    let mut status = [p.primary; 5];
    for (dest, key) in status.iter_mut().zip([
        "notApplicable",
        "unavailable",
        "stopped",
        "running",
        "unknown",
    ]) {
        *dest = token(&c["availability"]["states"][key]["ink"])?
    }
    let style = Style {
        rail: amount(&m["railWidth"], 178., 250.)?,
        gap: amount(&m["panelGap"], 6., 26.)?,
        gutter: amount(&m["gutter"], 12., 36.)?,
        radius: amount(&c["panel"]["radius"], 0., 32.)?,
        nav_radius: amount(&n["radius"], 0., 32.)?,
        button_radius: amount(&primary["radius"], 0., 9999.)?,
        hover_radius: amount(&primary["states"]["hover"]["radius"], 0., 9999.)?,
        signal: get("signal")?,
        action: token(&primary["fill"])?,
        hover: token(&primary["states"]["hover"]["fill"])?,
        on_action: token(&primary["ink"])?,
        rail_text: token(&c["rail"]["ink"])?,
        dim: token(&n["ink"])?,
        raised: token(&h["fill"])?,
        over: token(&h["ink"])?,
        selected: token(&sel["fill"])?,
        current: token(&sel["ink"])?,
        bar,
        marker,
        chart: token(&c["telemetry"]["fill"])?,
        chart_text: token(&c["telemetry"]["ink"])?,
        chart_hint: get("chartHint").unwrap_or(get("chartText")?),
        grid: token(&plot["grid"])?,
        down: token(&plot["series"][0])?,
        up: token(&plot["series"][1])?,
        line: amount(&plot["lineWidth"], 0.5, 5.)?,
        wash: amount(&plot["fillOpacity"], 0., 0.7)?,
        map: pattern(&c["map"])?,
        backdrop: pattern(&c["workspace"])?,
        title: amount(&t["type"]["heading"], 20., 36.)?,
        metric: amount(&t["type"]["metric"], 17., 34.)?,
        strip: amount(&notice["railSize"], 0., 14.)?,
        hatch: c["rail"]["layers"][0]["kind"] == "hatch",
        accents,
        status,
    };
    if style.selected == style.raised && style.current == style.over && bar == 0. {
        return Err("Selection must differ from hover".into());
    }
    p.motion = crate::motion::Motion::parse(t)?;
    p.skin = Some(style);
    Ok(p)
}
fn parse(key: &str, raw: &str) -> Result<Skin, String> {
    let t: Value = serde_json::from_str(raw).map_err(|e| format!("JSON line {}", e.line()))?;
    if t["format"] != "interconn.theme/1" {
        return Err("Expected interconn.theme/1".into());
    }
    // Legacy exports may carry a localized name and a separate English label.
    let name = t["nameEn"]
        .as_str()
        .or_else(|| t["name"].as_str())
        .filter(|s| {
            !s.trim().is_empty() && s.chars().count() <= 40 && !s.chars().any(char::is_control)
        })
        .ok_or("Invalid name")?;
    Ok(Skin {
        original: Some(t.clone()),
        tuning: vec![],
        choice: Choice(key.into(), name.into()),
        pair: [compile(&t, false)?, compile(&t, true)?],
        source: Some(t),
    })
}
pub fn folder(exe: &Path) -> PathBuf {
    backend::data_dir(exe).join("themes")
}
fn read(path: &Path) -> Result<String, String> {
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 65536)
    {
        return Err("Expected a local JSON file <= 64 KiB".into());
    }
    let mut s = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(65537).read_to_string(&mut s))
        .map_err(|e| e.to_string())?;
    if s.len() > 65536 {
        return Err("File too large".into());
    }
    Ok(s)
}
impl Library {
    pub fn load(exe: &Path) -> (Self, bool) {
        let settings = read(&backend::data_file(exe, "appearance.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_default();
        let mut items = [
            parse("workbench", DEFAULT).unwrap(),
            Skin {
                original: None,
                tuning: vec![],
                choice: Choice("classic".into(), "Original".into()),
                pair: [Palette::light(), Palette::dark()],
                source: None,
            },
        ];
        let mut warning = String::new();
        let dir = folder(exe);
        if let Err(e) = fs::create_dir_all(&dir) {
            warning = e.to_string()
        }
        // A single named override keeps the menu stable even with many saved exports.
        let path = dir.join("endfield.theme.json");
        if path.exists() {
            match read(&path).and_then(|raw| parse("workbench", &raw)) {
                Ok(theme) => items[0] = theme,
                Err(e) => warning = format!("endfield.theme.json: {e}"),
            }
        }
        items[0].choice.1 = "Endfield".into();
        // Preserve the old ID at the persistence boundary. The UI migrates
        // retired IDs to Endfield without shipping those presets.
        let selected = match settings["theme"].as_str() {
            Some("industrial") => Choice("industrial".into(), "Endfield · Industrial".into()),
            Some("blueprint") => Choice("blueprint".into(), "Endfield · Blueprint".into()),
            Some("classic") => items[1].choice.clone(),
            _ => items[0].choice.clone(),
        };
        for item in &mut items {
            let key = if item.choice.0 == "workbench"
                && matches!(selected.0.as_str(), "industrial" | "blueprint")
            {
                &selected.0
            } else {
                &item.choice.0
            };
            if let Some(a) = settings["adjustments"].get(key).and_then(Value::as_array) {
                for raw in a.iter().take(6) {
                    if let Ok(update) = serde_json::from_value(raw.clone()) {
                        let _ = item.adjust(update);
                    }
                }
            }
        }
        (
            Self {
                language: crate::i18n::Language::parse(settings["language"].as_str()),
                reduced: settings["reducedMotion"] == true,
                items,
                selected,
                warning,
            },
            settings["dark"] == true,
        )
    }
    pub fn for_ui(exe: &Path) -> (Self, bool) {
        let (mut lib, dark) = Self::load(exe);
        lib.selected = lib.active().choice.clone();
        lib.set_language(lib.language);
        (lib, dark)
    }
    pub fn set_language(&mut self, language: crate::i18n::Language) {
        self.language = language;
        let original = &mut self.items[1].choice;
        original.1 = crate::i18n::pick(
            language == crate::i18n::Language::Chinese,
            "Original",
            "原版",
        )
        .into();
        if self.selected.0 == original.0 {
            self.selected = original.clone();
        }
    }
    pub fn choices(&self) -> Vec<Choice> {
        self.items.iter().map(|s| s.choice.clone()).collect()
    }
    fn active(&self) -> &Skin {
        self.items
            .iter()
            .find(|s| s.choice == self.selected)
            .unwrap_or(&self.items[0])
    }
    pub fn palette(&self, dark: bool) -> Palette {
        let mut p = self.active().pair[dark as usize];
        p.zh = self.language == crate::i18n::Language::Chinese;
        if self.reduced {
            p.motion.reduce();
        }
        p
    }
    pub fn save(&self, exe: &Path, dark: bool) -> Result<(), String> {
        let mut adj = serde_json::Map::new();
        for item in &self.items {
            if !item.tuning.is_empty() {
                adj.insert(item.choice.0.clone(), json!(item.tuning));
            }
        }
        backend::atomic_write_json(
            exe,
            "appearance.json",
            &json!({"language":self.language.key(),"theme":self.selected.0,"dark":dark,"reducedMotion":self.reduced,"adjustments":adj}),
        )
    }
    pub fn export(&self, exe: &Path) -> Result<PathBuf, String> {
        use std::io::Write;
        let src = self
            .active()
            .source
            .as_ref()
            .ok_or("Select Endfield to export")?;
        let path = folder(exe).join(format!(
            "custom-{}.theme.json",
            crate::model::now_epoch_ms()
        ));
        let bytes = serde_json::to_vec_pretty(src).map_err(|e| e.to_string())?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(&bytes))
            .map_err(|e| e.to_string())?;
        Ok(path)
    }
}
#[test]
fn themes_checked_before_use() {
    for src in [DEFAULT, INDUSTRIAL, BLUE] {
        let theme = parse("demo", src).unwrap();
        for p in theme.pair {
            assert!(p.skin.is_some())
        }
    }
    assert!(parse("bad", &DEFAULT.replace("#FEEC00", "url(http://example)")).is_err());
    assert!(parse(
        "bad",
        &DEFAULT.replace("\"railWidth\": 200", "\"railWidth\": 99999")
    )
    .is_err());
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub enum Adjust {
    Tint(usize),
    Gap(u8),
    Radius(u8),
    Strip(u8),
    Texture(u8),
    Reset,
}
const COLORS: [&str; 4] = ["#FEEC00", "#52DEFF", "#FF9862", "#A2F2AA"];
impl Skin {
    fn adjust(&mut self, update: Adjust) -> Result<(), String> {
        let mut t = self.original.clone().ok_or("V2")?;
        let mut tuning = self.tuning.clone();
        tuning.retain(|a| std::mem::discriminant(a) != std::mem::discriminant(&update));
        if matches!(update, Adjust::Reset) {
            tuning.clear()
        } else {
            tuning.push(update)
        }
        for a in &tuning {
            match *a {
                Adjust::Tint(i) => {
                    let hex = COLORS.get(i).ok_or("tint")?;
                    for k in ["signal", "button", "regC"] {
                        t["palette"]["shared"][k] = json!(hex)
                    }
                }
                Adjust::Radius(r) => t["components"]["panel"]["radius"] = json!(r),
                Adjust::Gap(g) => t["metrics"]["panelGap"] = json!(g),
                Adjust::Strip(s) => t["components"]["receipt"]["railSize"] = json!(s),
                Adjust::Texture(v) => {
                    if let Some(layer) = t["components"]["map"]["layers"].get_mut(0) {
                        layer["opacity"] = json!(v as f32 / 100.)
                    }
                }
                Adjust::Reset => {}
            }
        }
        self.pair = [compile(&t, false)?, compile(&t, true)?];
        self.source = Some(t);
        self.tuning = tuning;
        Ok(())
    }
}
impl Library {
    pub fn adjust(&mut self, update: Adjust) -> Result<(), String> {
        let item = self
            .items
            .iter_mut()
            .find(|s| s.choice == self.selected)
            .ok_or("Theme not found")?;
        item.adjust(update)
    }
}
#[test]
fn tuning_roundtrips_and_never_mutates_import() {
    let mut item = parse("demo", DEFAULT).unwrap();
    let raw = item.original.clone();
    item.adjust(Adjust::Gap(19)).unwrap();
    assert!(item.adjust(Adjust::Gap(255)).is_err());
    assert_eq!(item.pair[1].skin.unwrap().gap, 19.);
    item.adjust(Adjust::Reset).unwrap();
    assert_eq!(item.source, raw);
}
#[test]
fn selected_remains_identical_across_pointer_states() {
    use crate::theme::sidebar_nav_btn;
    use iced::widget::button::Status;
    for src in [DEFAULT, INDUSTRIAL, BLUE] {
        for p in parse("theme", src).unwrap().pair {
            let theme = p.iced_theme();
            let selected = sidebar_nav_btn(p, true);
            let active = selected(&theme, Status::Active);
            for s in [Status::Hovered, Status::Pressed] {
                let other = selected(&theme, s);
                assert_eq!(active.background, other.background);
                assert_eq!(active.text_color, other.text_color);
                assert_ne!(
                    active.background,
                    sidebar_nav_btn(p, false)(&theme, s).background
                );
            }
        }
    }
}

#[test]
fn old_appearance_keeps_theme_but_no_language_switch() {
    let dir = std::env::temp_dir().join(format!(
        "interconn-look-{}-{}",
        std::process::id(),
        crate::model::now_epoch_ms()
    ));
    let exe = dir.join("client.exe");
    let path = backend::data_file(&exe, "appearance.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, r#"{"theme":"industrial","dark":true,"zh":true}"#).unwrap();
    let (mut lib, dark) = Library::load(&exe);
    assert!(dark);
    assert_eq!(lib.selected.0, "industrial");
    assert_eq!(lib.selected.to_string(), "Endfield · Industrial");
    lib.reduced = true;
    lib.save(&exe, dark).unwrap();
    let saved: Value = serde_json::from_str(&read(&path).unwrap()).unwrap();
    assert!(saved.get("zh").is_none());
    assert!(Library::load(&exe).0.reduced);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn language_and_theme_are_independent_and_only_two_choices_are_visible() {
    use crate::i18n::Language;
    let dir = std::env::temp_dir().join(format!(
        "interconn-locale-{}-{}",
        std::process::id(),
        crate::model::now_epoch_ms()
    ));
    let exe = dir.join("client.exe");
    let path = backend::data_file(&exe, "appearance.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, r#"{"theme":"industrial","zh":true,"dark":true}"#).unwrap();
    let (mut lib, dark) = Library::for_ui(&exe);
    assert!(dark && !lib.palette(true).zh);
    assert_eq!(lib.selected.to_string(), "Endfield");
    assert_eq!(lib.choices().len(), 2);
    let export = lib.export(&exe).unwrap();
    fs::copy(export, folder(&exe).join("endfield.theme.json")).unwrap();
    lib.selected = lib.choices()[1].clone();
    lib.set_language(Language::Chinese);
    lib.save(&exe, dark).unwrap();
    let (mut lib, dark) = Library::for_ui(&exe);
    assert!(lib.palette(dark).zh && lib.palette(dark).skin.is_none());
    assert_eq!(lib.choices().len(), 2);
    assert_eq!(lib.selected.to_string(), "原版");
    lib.set_language(Language::English);
    assert_eq!(lib.selected.to_string(), "Original");
    assert!(lib.palette(false).skin.is_none());
    fs::remove_dir_all(dir).unwrap();
}
