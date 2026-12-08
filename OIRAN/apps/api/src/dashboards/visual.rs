use super::{invalid, text_has_identity, DashboardError, UserKpiUnits};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Visual {
    columns: Option<u8>,
    time: Option<Range>,
    aggregation: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
enum Range {
    Global,
    Relative {
        minutes: f64,
        zone: String,
    },
    Absolute {
        from: String,
        to: String,
        zone: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Graph {
    row_columns: Option<u8>,
    id: String,
    legacy_step: Option<u64>,
    series: Vec<Series>,
    kind: String,
    axes: Axes,
    time: Range,
    aggregation: String,
    #[serde(rename = "showTitle")]
    _show_title: bool,
    #[serde(rename = "legend")]
    _legend: bool,
    #[serde(rename = "grid")]
    _grid: bool,
    #[serde(rename = "tooltip")]
    _tooltip: bool,
    thresholds: Vec<Threshold>,
    #[serde(rename = "xLabels")]
    _x_labels: Option<bool>,
    #[serde(rename = "xGrid")]
    _x_grid: Option<bool>,
    #[serde(rename = "showThresholds")]
    _show_thresholds: Option<bool>,
    #[serde(rename = "seriesLabels")]
    _series_labels: Option<bool>,
    #[serde(rename = "showCurrent")]
    _show_current: Option<bool>,
    x_title: Option<String>,
    dimensions: Option<Vec<String>>,
    dimension_display: Option<String>,
    x_series: Option<String>,
    x_min: Option<f64>,
    x_max: Option<f64>,
    x_decimals: Option<u8>,
    x_category_sort: Option<String>,
    x_ticks: Option<u8>,
    x_format: Option<String>,
    background: Option<String>,
    refresh_seconds: Option<u16>,
    #[serde(rename = "crosshair")]
    _crosshair: Option<bool>,
    #[serde(rename = "stackBars")]
    _stack_bars: Option<bool>,
    histogram: Option<Histogram>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Series {
    id: String,
    kpi: String,
    alias: String,
    color: String,
    kind: String,
    axis: String,
    #[serde(rename = "visible")]
    _visible: bool,
    dash: String,
    width: f64,
    opacity: f64,
    point_size: f64,
    point_shape: String,
    bar_width: f64,
    area_opacity: Option<f64>,
    area_color: Option<String>,
    #[serde(rename = "areaBorder")]
    _area_border: Option<bool>,
    bar_radius: Option<f64>,
    max_bar_width: Option<f64>,
    #[serde(rename = "barLabels")]
    _bar_labels: Option<bool>,
    aggregation: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Histogram {
    bins: Option<u8>,
    width: Option<f64>,
    min: Option<f64>,
    max: Option<f64>,
    #[serde(rename = "percent")]
    _percent: Option<bool>,
}

impl Histogram {
    fn valid(&self) -> bool {
        self.bins.map_or(true, |v| (1..=100).contains(&v))
            && self.width.map_or(true, |v| v.is_finite() && v > 0.0)
            && !(self.bins.is_some() && self.width.is_some())
            && self.min.map_or(true, f64::is_finite)
            && self.max.map_or(true, f64::is_finite)
            && self.min.zip(self.max).map_or(true, |(min, max)| min < max)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Axes {
    left: Axis,
    right: Axis,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Axis {
    title: String,
    min: Option<f64>,
    max: Option<f64>,
    decimals: u8,
    logarithmic: bool,
    #[serde(rename = "enabled")]
    _enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Threshold {
    value: f64,
    label: String,
    color: String,
    axis: String,
    dash: String,
}

fn member(value: &str, allowed: &[&str]) -> bool {
    allowed.contains(&value)
}

fn aggregation(value: &str, allow_global: bool) -> bool {
    member(value, &["15m", "1h", "1d", "1w", "1M"]) || allow_global && value == "global"
}

fn zone(value: &str) -> bool {
    member(value, &["UTC", "local"])
}

// JS writes canonical ISO-8601 UTC strings with millisecond precision.
fn timestamp(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 24
        || ![4, 7, 10, 13, 16, 19, 23]
            .into_iter()
            .zip(b"--T::.Z")
            .all(|(i, c)| b[i] == *c)
    {
        return false;
    }
    let digits = |start: usize, end: usize| {
        let span = &b[start..end];
        span.iter()
            .all(u8::is_ascii_digit)
            .then(|| span.iter().fold(0u32, |n, d| n * 10 + u32::from(*d - b'0')))
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second), Some(_)) = (
        digits(0, 4),
        digits(5, 7),
        digits(8, 10),
        digits(11, 13),
        digits(14, 16),
        digits(17, 19),
        digits(20, 23),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    day > 0 && day <= days && hour < 24 && minute < 60 && second < 60
}

impl Range {
    fn valid(&self, allow_global: bool) -> bool {
        match self {
            Self::Global => allow_global,
            Self::Relative { minutes, zone: z } => (1.0..=525_600.0).contains(minutes) && zone(z),
            Self::Absolute { from, to, zone: z } => {
                timestamp(from) && timestamp(to) && from < to && zone(z)
            }
        }
    }
}

fn label(value: &str) -> bool {
    value.chars().count() <= 60 && !value.chars().any(char::is_control) && !text_has_identity(value)
}
fn color(value: &str) -> bool {
    member(
        value,
        &[
            "kpi-accent",
            "chart-1",
            "chart-2",
            "chart-3",
            "chart-4",
            "chart-5",
        ],
    ) || (value.len() == 7
        && value.starts_with('#')
        && value.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit))
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
// 2.54.0 (CLAUDE1 OIRAN-POLARIS #14 7444442744) — the seconds (`_s`) and the
// mean per flow (`_per_flow`) of `KPI_IDS` are their own units, like `_ms`
// (2.42.2): none of them shares an axis with a count.
fn unit(kpi: &str) -> &'static str {
    if kpi.ends_with("_ratio") {
        "%"
    } else if kpi.ends_with("_ms") {
        "ms"
    } else if kpi.ends_with("_s") {
        "s"
    } else if kpi.ends_with("_per_flow") {
        "per_flow"
    } else {
        "sessions"
    }
}

// 2.58.1-r3 (FAIL CLAUDE1 OIRAN-POLARIS #14 7455138097 (a), (c)) — the KPI
// of a graph series: an internal id (`KPI_IDS`), a `computed` catalogue code
// (read through its internal id), or a user KPI `user:<uuid>`, whose unit is
// given by its definition (`UserKpiUnits`: `%` with a « divided by », else
// `sessions` or `messages`; read in the user KPI store for the role before
// the dashboard is saved).
fn internal_kpi(kpi: &str) -> Option<&'static str> {
    if let Some(id) = crate::kpi_series::KPI_IDS.iter().find(|id| **id == kpi) {
        return Some(id);
    }
    match crate::kpi_catalog::by_code(kpi).map(|row| row.state) {
        Some(crate::kpi_catalog::State::Computed(internal)) => Some(internal),
        _ => None,
    }
}

fn series_kpi_known(kpi: &str) -> bool {
    internal_kpi(kpi).is_some_and(plottable) || crate::user_kpis::user_kpi_id(kpi).is_some()
}

fn series_unit(kpi: &str, units: &UserKpiUnits) -> &'static str {
    if crate::user_kpis::user_kpi_id(kpi).is_some() {
        return units.get(kpi).copied().unwrap_or("messages");
    }
    unit(internal_kpi(kpi).unwrap_or(kpi))
}

// 2.54.0 — a `*.by_cause` KPI serves a breakdown aggregated over the window
// (`releases_by_cause`), not a series of points: no graph can draw it.
fn plottable(kpi: &str) -> bool {
    !kpi.ends_with(".by_cause")
}
fn axis(value: &str) -> bool {
    member(value, &["left", "right"])
}
fn dash(value: &str) -> bool {
    member(value, &["solid", "dashed", "dotted"])
}

impl Axis {
    fn valid(&self) -> bool {
        label(&self.title)
            && self.decimals <= 6
            && (!self.logarithmic
                || self.min.map_or(true, |value| value > 0.0)
                    && self.max.map_or(true, |value| value > 0.0))
            && self.min.zip(self.max).map_or(true, |(min, max)| min < max)
    }
}

pub(super) fn validate_visual(value: &Value) -> Result<(), DashboardError> {
    let visual: Visual = serde_json::from_value(value.clone())
        .map_err(|_| invalid("invalid dashboard visual configuration"))?;
    if !visual.columns.map_or(true, |v| (1..=3).contains(&v))
        || !visual.time.map_or(true, |time| time.valid(false))
        || !visual.aggregation.map_or(true, |v| aggregation(&v, false))
    {
        return Err(invalid("invalid dashboard time or aggregation"));
    }
    Ok(())
}

pub(super) fn validate_content(value: &Value, kpi: &str) -> Result<(), DashboardError> {
    let bad = || invalid("invalid dashboard widget content");
    let object = value.as_object().ok_or_else(bad)?;
    let kind = value["type"].as_str().ok_or_else(bad)?;
    let members: &[&str] = match kind {
        // 2.59.11 (ordre Sadok OIRAN-POLARIS #14 7514191787) — champs écrits
        // par l'éditeur de la Web 2.10.82 (commits Lovable) : boîte (`valign`,
        // couleurs de fond et de bordure, `borderWidth`, `radius`), en-tête
        // (`iconName`, `iconSize`, `subtitleWeight`, `gap`), graisse du texte
        // et de la valeur, interligne. La liste reste FERMÉE.
        "header" => &["text", "subtitle", "size", "weight", "icon", "background", "border", "padding", "subtitleSize", "subtitleColor", "iconColor", "before", "after",
            "iconName", "iconSize", "subtitleWeight", "gap", "valign", "backgroundColor", "borderColor", "borderWidth", "radius"],
        "text" => &["text", "title", "size", "background", "border", "padding", "span", "backgroundColor",
            "weight", "lineHeight", "valign", "borderColor", "borderWidth", "radius"],
        "separator" => &["line", "width", "thickness", "before", "after", "opacity"],
        "value" => &["range", "precision", "size", "icon", "unit", "background", "border", "reduction", "trend", "desired", "warning", "critical", "aggregation", "sparkline", "showValue",
            "weight", "valign", "backgroundColor", "borderColor", "borderWidth", "radius"],
        _ => return Err(bad()),
    };
    if object.keys().any(|key| !members.contains(&key.as_str()) && !["type", "id", "align", "color"].contains(&key.as_str()))
        || !value["id"].as_str().is_some_and(uuid)
        || !value["align"].as_str().is_some_and(|v| member(v, &["left","center","right"]))
        || !value["color"].as_str().is_some_and(|v| v.is_empty() || v.starts_with('#') && color(v))
        || (kind != "value" && !kpi.is_empty()) {
        return Err(bad());
    }
    let text = |key: &str, max: usize| value[key].as_str().is_some_and(|v| {
        v.chars().count() <= max && !text_has_identity(v)
            && !v.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
    });
    let num = |key: &str, min: f64, max: f64| value[key].as_f64().is_some_and(|v| (min..=max).contains(&v));
    let choice = |key: &str, options: &[&str]| value[key].as_str().is_some_and(|v| member(v, options));
    let flags = |keys: &[&str]| keys.iter().all(|key| value[*key].is_boolean());
    let card = || flags(&["background","border"]);
    let optional_num = |key: &str, min, max| !object.contains_key(key) || num(key,min,max);
    let optional_color = |key: &str| !object.contains_key(key) || value[key].as_str().is_some_and(|v| v.starts_with('#') && color(v));
    // 2.59.11 — graisses de l'éditeur (`weights`) et champs de boîte communs
    // à l'en-tête, au texte et à la valeur.
    let weight = |key: &str| matches!(value[key].as_u64(), Some(400|500|600|700));
    let optional_weight = |key: &str| !object.contains_key(key) || weight(key);
    let boxed = || (!object.contains_key("valign") || choice("valign",&["top","center","bottom"]))
        && optional_color("backgroundColor") && optional_color("borderColor")
        && optional_num("borderWidth",1.,6.) && optional_num("radius",0.,24.);
    let valid = match kind {
        "header" => text("text",120) && text("subtitle",240) && num("size",12.,28.) /* MUTATION ancienne borne */
            && num("padding",0.,48.) && weight("weight")
            && flags(&["icon"]) && card() && boxed()
            && optional_num("subtitleSize",10.,24.) && optional_weight("subtitleWeight")
            && optional_num("before",0.,40.) && optional_num("after",0.,40.)
            && optional_num("iconSize",12.,40.) && optional_num("gap",0.,32.)
            && (!object.contains_key("iconName") || choice("iconName",&["heading","chart","activity","signal","antenna","server","shield","gauge"]))
            && optional_color("subtitleColor") && optional_color("iconColor"),
        "text" => text("title",120) && text("text",4_000) && num("size",11.,28.)
            && num("padding",0.,48.) && card() && boxed()
            && optional_weight("weight") && optional_num("lineHeight",1.,2.4)
            && (!object.contains_key("span") || matches!(value["span"].as_u64(),Some(4|6|12))),
        "separator" => choice("line",&["solid","dashed","dotted"]) && num("thickness",1.,6.)
            && num("width",10.,100.) && num("before",0.,40.) && num("after",0.,40.) && num("opacity",0.1,1.),
        "value" => serde_json::from_value::<Range>(value["range"].clone()).is_ok_and(|range| range.valid(false))
            && value["precision"].as_u64().is_some_and(|v| v <= 6) && num("size",14.,56.)
            && boxed() && optional_weight("weight")
            && choice("trend",&["none","absolute","percentage","points"])
            && choice("desired",&["increase","decrease"])
            && (value["reduction"] == "latest" || kpi == "kpi.sessions.total" && choice("reduction",&["sum","mean","minimum","maximum","count"]))
            && flags(&["icon","unit"]) && card()
            && (!object.contains_key("aggregation") || value["aggregation"].as_str().is_some_and(|v| aggregation(v,false)))
            && ["sparkline","showValue"].iter().all(|key| !object.contains_key(*key) || value[*key].is_boolean())
            && ["warning","critical"].iter().all(|key| !object.contains_key(*key) || value[*key].as_f64().is_some_and(f64::is_finite)),
        _ => false,
    };
    if valid { Ok(()) } else { Err(bad()) }
}

pub(super) fn validate_graph(
    value: &Value,
    primary: &str,
    units: &UserKpiUnits,
) -> Result<(), DashboardError> {
    let graph: Graph = serde_json::from_value(value.clone())
        .map_err(|_| invalid("invalid visual graph configuration"))?;
    if !uuid(&graph.id)
        || !graph
            .legacy_step
            .map_or(true, |step| (60..=31_536_000).contains(&step))
        || !graph.refresh_seconds.map_or(true, |v| matches!(v, 0 | 60 | 300))
        || !graph.histogram.as_ref().map_or(true, Histogram::valid)
        || !graph.row_columns.map_or(true, |v| (1..=3).contains(&v))
        || graph.series.len() > 12
        || graph.thresholds.len() > 8
        || !graph.x_title.as_deref().map_or(true, label)
        || !graph.x_min.map_or(true, f64::is_finite)
        || !graph.x_max.map_or(true, f64::is_finite)
        || !graph.x_min.zip(graph.x_max).map_or(true, |(min, max)| min < max)
        || !graph.x_decimals.map_or(true, |v| v <= 9)
        || !graph.x_category_sort.as_deref().map_or(true, |v| member(v, &["observed", "alphabetical"]))
        || !graph.x_ticks.map_or(true, |v| (2..=10).contains(&v))
        || !graph
            .x_format
            .as_deref()
            .map_or(true, |v| member(v, &["date-time", "time"]))
        || !graph
            .background
            .as_deref()
            .map_or(true, |v| member(v, &["panel", "workspace"]))
        || !graph.time.valid(true)
        || !aggregation(&graph.aggregation, true)
        || !graph.axes.left.valid()
        || !graph.axes.right.valid()
    {
        return Err(invalid("invalid visual graph limits or axes"));
    }
    if graph.series.first().map_or("", |s| s.kpi.as_str()) != primary {
        return Err(invalid("visual graph primary KPI mismatch"));
    }
    let mut ids = HashSet::new();
    let mut left = HashSet::new();
    let mut right = HashSet::new();
    for s in &graph.series {
        if !uuid(&s.id)
            || !ids.insert(&s.id)
            || !series_kpi_known(&s.kpi)
            || !label(&s.alias)
            || !color(&s.color)
            || !axis(&s.axis)
            || !dash(&s.dash)
            || !member(&s.kind, &["line", "bar", "points", "area", "line-points", "area-points", "step"])
            || !member(&s.point_shape, &["circle", "square"])
            || !(1.0..=6.0).contains(&s.width)
            || !(0.05..=1.0).contains(&s.opacity)
            || !(1.0..=12.0).contains(&s.point_size)
            || !(0.1..=1.0).contains(&s.bar_width)
            || !s.area_opacity.map_or(true, |v| (0.0..=1.0).contains(&v))
            || !s.area_color.as_deref().map_or(true, color)
            || !s.bar_radius.map_or(true, |v| (0.0..=12.0).contains(&v))
            || !s.max_bar_width.map_or(true, |v| (2.0..=80.0).contains(&v))
            || !s
                .aggregation
                .as_deref()
                .map_or(true, |v| aggregation(v, false))
        {
            return Err(invalid("invalid visual graph series"));
        }
        if s.axis == "left" {
            left.insert(series_unit(&s.kpi, units));
        } else {
            right.insert(series_unit(&s.kpi, units));
        }
    }
    if let Some(dimensions) = graph.dimensions.as_ref() {
        if !(1..=2).contains(&dimensions.len())
            || dimensions.iter().any(|field| field != "cell_id" && !crate::user_kpis::ATTRIBUTES.contains(&field.as_str()))
            || dimensions.len() == 2 && dimensions[0] == dimensions[1]
            || graph.series.len() != 1
            || crate::user_kpis::user_kpi_id(primary).is_none()
            || !member(&graph.kind, &["cartesian", "table"])
            || graph.x_series.is_some()
            || !graph.dimension_display.as_deref().map_or(true, |v| member(v, &["line", "line-points", "area", "stacked-area", "grouped-bars", "stacked-bars", "percent-bars", "table"]))
        {
            return Err(invalid("invalid dimensional chart"));
        }
    } else if graph.dimension_display.is_some() {
        return Err(invalid("dimension display requires dimensions"));
    }
    if let Some(id) = graph.x_series.as_ref() {
        let eligible = graph.series.iter().find(|series| &series.id == id);
        let valid = eligible.map_or(false, |source| {
            graph.kind == "cartesian"
                && graph.series.iter().any(|series| series.kpi != source.kpi)
                && graph.series.iter().all(|series| {
                    member(
                        &series.kpi,
                        &[
                            "kpi.sessions.total",
                            "kpi.sessions.failed",
                            "kpi.sessions.failure_ratio",
                            "kpi.registration.success_ratio",
                            "kpi.pdu.success_ratio",
                        ],
                    ) && series.aggregation.as_deref().unwrap_or(&graph.aggregation)
                        == source.aggregation.as_deref().unwrap_or(&graph.aggregation)
                        && (graph.legacy_step.is_none()
                            || series.aggregation.is_some() == source.aggregation.is_some())
                        && (&series.id == id || series.kind == "points")
                })
        });
        if !valid {
            return Err(invalid("invalid numeric X-axis series"));
        }
    }
    let causes = graph.series.iter().any(|s| s.kpi == "kpi.causes.top");
    let kind_ok = if causes {
        graph.series.len() == 1 && member(&graph.kind, &["pie", "donut", "table", "cartesian"])
    } else {
        member(&graph.kind, &["cartesian", "table"])
            || graph.series.len() == 1
                && (member(&graph.kind, &["card", "histogram"])
                    || graph.kind == "gauge" && series_unit(primary, units) == "%")
    };
    if !kind_ok
        || left.len() > 1
        || right.len() > 1
        || graph.thresholds.iter().any(|t| {
            !t.value.is_finite()
                || !label(&t.label)
                || !axis(&t.axis)
                || !color(&t.color)
                || !dash(&t.dash)
        })
    {
        return Err(invalid(
            "incompatible visual graph type, units or thresholds",
        ));
    }
    Ok(())
}
