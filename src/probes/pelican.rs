use super::*;
use anyhow::bail;
use quick_xml::{Reader, events::Event};
use std::collections::BTreeMap;
use svgtypes::{SimplePathSegment as Segment, SimplifyingPathParser, Transform};

const LIMIT: usize = 256 * 1024;
const EMPTY: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>"#;
pub(super) fn build(r: &mut ChaCha8Rng, q: &Request) -> Vec<Call> {
    let mut prompt =
        "Generate an SVG of a pelican riding a bicycle. Return only the SVG.".to_string();
    let mut meta = Value::Null;
    if !q.canonical && q.seed != 0 {
        let w = 4 * r.random_range(140..=240);
        let h = w * 3 / 4;
        let facing = if r.random_bool(0.5) { "left" } else { "right" };
        let spokes = r.random_range(6..=14);
        let color = |r: &mut ChaCha8Rng| format!("#{:06x}", r.random_range(0u32..0x1000000));
        let frame = color(r);
        let beak = color(r);
        let side = if r.random_bool(0.5) { "left" } else { "right" };
        let other = if side == "left" { "right" } else { "left" };
        prompt.push_str(&format!(" Use viewBox=\"0 0 {w} {h}\". Face {facing}. Draw {spokes} individual line spokes per wheel, a {frame} frame, a {beak} beak with a pouch, a hat above the head, a round sun at top {side}, a cloud at top {other}, and a ground line below both wheels."));
        meta = json!({"width":w,"height":h,"facing":facing,"spokes":spokes,"frame":frame,"beak":beak,"sun":side});
    }
    vec![Call::new(prompt, 8192, meta)]
}

#[derive(Clone, Copy, Default, Debug)]
struct Bounds {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}
impl Bounds {
    fn left(self) -> f64 {
        self.x - self.w / 2.
    }
    fn right(self) -> f64 {
        self.x + self.w / 2.
    }
    fn top(self) -> f64 {
        self.y - self.h / 2.
    }
    fn bottom(self) -> f64 {
        self.y + self.h / 2.
    }
    fn radius(self) -> f64 {
        (self.w + self.h) / 4.
    }
    fn from_points(points: &[(f64, f64)], m: Transform) -> Option<Self> {
        let (mut l, mut r, mut t, mut b) = (
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
        );
        for &(x, y) in points {
            let (x, y) = (m.a * x + m.c * y + m.e, m.b * x + m.d * y + m.f);
            if x.abs() > 1e7 || y.abs() > 1e7 || !x.is_finite() || !y.is_finite() {
                return None;
            }
            l = l.min(x);
            r = r.max(x);
            t = t.min(y);
            b = b.max(y);
        }
        (l < r || t < b).then_some(Self {
            x: (l + r) / 2.,
            y: (t + b) / 2.,
            w: r - l,
            h: b - t,
        })
    }
}
struct Shape {
    b: Bounds,
    round: bool,
    line: bool,
    color: String,
}
#[derive(Default, Clone)]
struct Group {
    matrix: Transform,
    fill: String,
    stroke: String,
}
fn compose(p: Transform, m: Transform) -> Transform {
    Transform::new(
        p.a * m.a + p.c * m.b,
        p.b * m.a + p.d * m.b,
        p.a * m.c + p.c * m.d,
        p.b * m.c + p.d * m.d,
        p.a * m.e + p.c * m.f + p.e,
        p.b * m.e + p.d * m.f + p.f,
    )
}
fn path(d: &str, count: &mut usize) -> Result<Vec<(f64, f64)>> {
    let mut points = vec![];
    let mut start = (0., 0.);
    let mut current = start;
    for s in SimplifyingPathParser::from(d) {
        *count += 1;
        ensure!(*count <= 20000, "path command limit");
        let (a, b) = current;
        match s? {
            Segment::MoveTo { x, y } => {
                start = (x, y);
                current = start;
            }
            Segment::LineTo { x, y } => current = (x, y),
            Segment::ClosePath => current = start,
            Segment::CurveTo {
                x1,
                y1,
                x2,
                y2,
                x,
                y,
            } => {
                for i in 1..12 {
                    let t = i as f64 / 12.;
                    let u = 1. - t;
                    let f = |a: f64, b: f64, c: f64, d: f64| {
                        u * u * u * a + 3. * u * u * t * b + 3. * u * t * t * c + t * t * t * d
                    };
                    points.push((f(a, x1, x2, x), f(b, y1, y2, y)));
                }
                current = (x, y);
            }
            Segment::Quadratic { x1, y1, x, y } => {
                for i in 1..12 {
                    let t = i as f64 / 12.;
                    let u = 1. - t;
                    points.push((
                        u * u * a + 2. * u * t * x1 + t * t * x,
                        u * u * b + 2. * u * t * y1 + t * t * y,
                    ));
                }
                current = (x, y);
            }
        }
        points.push(current)
    }
    ensure!(points.len() >= 2, "incomplete path");
    Ok(points)
}
type Attrs = BTreeMap<String, String>;
fn shape(tag: &str, a: &Attrs, g: &Group, count: &mut usize) -> Result<Option<Shape>> {
    let num = |key: &str| {
        a.get(key)
            .and_then(|s| s.trim_end_matches("px").parse::<f64>().ok())
            .unwrap_or(0.)
    };
    let mut round = false;
    let points = match tag {
        "circle" | "ellipse" => {
            let (rx, ry) = if tag == "circle" {
                (num("r"), num("r"))
            } else {
                (num("rx"), num("ry"))
            };
            if rx <= 0. || ry <= 0. {
                return Ok(None);
            }
            round = true;
            (0..32)
                .map(|i| {
                    let theta = i as f64 * std::f64::consts::TAU / 32.;
                    (num("cx") + rx * theta.cos(), num("cy") + ry * theta.sin())
                })
                .collect()
        }
        "line" => vec![(num("x1"), num("y1")), (num("x2"), num("y2"))],
        "rect" => {
            let (x, y, w, h) = (num("x"), num("y"), num("width"), num("height"));
            if w <= 0. || h <= 0. {
                return Ok(None);
            }
            vec![(x, y), (x + w, y), (x + w, y + h), (x, y + h)]
        }
        "polygon" | "polyline" => {
            svgtypes::PointsParser::from(a.get("points").context("missing points")?.as_str())
                .collect()
        }
        "path" => {
            let points = path(a.get("d").context("missing path")?, count)?;
            round = points.len() >= 8;
            points
        }
        _ => return Ok(None),
    };
    let Some(b) = Bounds::from_points(&points, g.matrix) else {
        return Ok(None);
    };
    round &= (0.78..=1.28).contains(&(b.w / b.h));
    if round && tag == "path" {
        round = points
            .iter()
            .filter(|&&(x, y)| {
                let m = g.matrix;
                let dist = ((m.a * x + m.c * y + m.e - b.x) / (b.w / 2.))
                    .hypot((m.b * x + m.d * y + m.f - b.y) / (b.h / 2.));
                (0.8..1.2).contains(&dist)
            })
            .count()
            * 4
            >= points.len() * 3
    }
    Ok(Some(Shape {
        b,
        round,
        line: tag == "line",
        color: format!("{} {}", g.stroke, g.fill).to_ascii_lowercase(),
    }))
}

fn allowed(k: &str, v: &str) -> bool {
    match k {
        "fill" | "stroke" => {
            v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'#')
                || v.parse::<svgtypes::Color>().is_ok() && !v.contains(['\\', ';', ':', '/'])
        }
        "id" | "stroke-linecap" | "stroke-linejoin" | "fill-rule" => v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        "transform" => v.parse::<Transform>().is_ok(),
        "d" | "points" | "viewBox" | "x" | "y" | "x1" | "y1" | "x2" | "y2" | "r" | "rx" | "ry"
        | "cx" | "cy" | "width" | "height" | "stroke-width" | "fill-opacity" | "stroke-opacity"
        | "opacity" | "stroke-dasharray" => v
            .bytes()
            .all(|b| b.is_ascii_digit() || b" \t\r\n.,+-eE%pxMmLlHhVvCcSsQqTtAaZz".contains(&b)),
        _ => false,
    }
}
struct Scene {
    safe: String,
    canvas: Option<Bounds>,
    shapes: Vec<Shape>,
}
fn parse(raw: &str) -> Result<Scene> {
    ensure!(raw.len() <= LIMIT, "size limit");
    let mut reader = Reader::from_str(raw.trim());
    reader.config_mut().expand_empty_elements = true;
    let mut safe = String::new();
    let mut canvas = None;
    let mut shapes = vec![];
    let mut stack: Vec<Option<Group>> = vec![];
    let (mut nodes, mut cmds) = (0, 0);
    loop {
        match reader.read_event()? {
            Event::Start(e) => {
                nodes += 1;
                ensure!(nodes <= 2000 && stack.len() < 128, "element limit");
                let tag = std::str::from_utf8(e.name().into_inner())?;
                if stack.is_empty() {
                    ensure!(nodes == 1 && tag == "svg", "invalid SVG root")
                }
                if stack.last().is_some_and(Option::is_none)
                    || !matches!(
                        tag,
                        "svg"
                            | "g"
                            | "path"
                            | "circle"
                            | "ellipse"
                            | "line"
                            | "rect"
                            | "polygon"
                            | "polyline"
                    )
                    || tag == "svg" && nodes != 1
                {
                    stack.push(None);
                    continue;
                }
                let mut attrs = Attrs::new();
                for attr in e.attributes() {
                    let attr = attr?;
                    let k = std::str::from_utf8(attr.key.into_inner())?;
                    let v = attr.unescape_value()?;
                    if allowed(k, &v) {
                        attrs.insert(k.into(), v.into_owned());
                    }
                }
                safe.push('<');
                safe.push_str(tag);
                if tag == "svg" {
                    safe.push_str(" xmlns=\"http://www.w3.org/2000/svg\"");
                    if let Some(v) = attrs.get("viewBox") {
                        let nums = svgtypes::NumberListParser::from(v.as_str())
                            .collect::<Result<Vec<_>, _>>()?;
                        if let [x, y, w, h] = nums[..]
                            && w > 0.
                            && h > 0.
                        {
                            canvas = Some(Bounds {
                                x: x + w / 2.,
                                y: y + h / 2.,
                                w,
                                h,
                            })
                        }
                    }
                }
                for (k, v) in &attrs {
                    safe.push_str(&format!(
                        " {k}=\"{}\"",
                        quick_xml::escape::escape(v.as_str())
                    ));
                }
                safe.push('>');
                let mut group = stack.last().cloned().flatten().unwrap_or_default();
                if let Some(m) = attrs.get("transform") {
                    group.matrix = compose(group.matrix, m.parse()?);
                }
                if let Some(color) = attrs.get("fill") {
                    group.fill = color.clone()
                }
                if let Some(color) = attrs.get("stroke") {
                    group.stroke = color.clone()
                }
                if let Some(s) = shape(tag, &attrs, &group, &mut cmds)? {
                    shapes.push(s)
                }
                stack.push(Some(group));
            }
            Event::End(e) => {
                if stack.pop().context("unbalanced")?.is_some() {
                    safe.push_str("</");
                    safe.push_str(std::str::from_utf8(e.name().into_inner())?);
                    safe.push('>');
                }
            }
            Event::DocType(_) | Event::GeneralRef(_) => bail!("DTD or entity"),
            Event::Text(t) if stack.is_empty() => {
                ensure!(t.iter().all(u8::is_ascii_whitespace), "text outside root")
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(
        nodes > 0 && stack.is_empty() && safe.len() <= LIMIT,
        "truncated or oversized SVG"
    );
    Ok(Scene {
        safe,
        canvas,
        shapes,
    })
}
fn wheels(shapes: &[Shape]) -> Option<(Bounds, Bounds)> {
    let mut best = None;
    let mut size = 0.;
    for (i, a) in shapes.iter().enumerate().filter(|(_, s)| s.round) {
        for b in shapes[i + 1..].iter().filter(|s| s.round) {
            let (l, r) = if a.b.x < b.b.x {
                (a.b, b.b)
            } else {
                (b.b, a.b)
            };
            let mean = (l.radius() + r.radius()) / 2.;
            if mean > size
                && (0.7..=1.3).contains(&(l.radius() / r.radius()))
                && (l.y - r.y).abs() <= 0.4 * mean
                && (2.0..=6.).contains(&((r.x - l.x) / mean))
            {
                best = Some((l, r));
                size = mean
            }
        }
    }
    best
}
fn evaluate(scene: Scene, variant: &Value) -> Grade {
    let shapes = &scene.shapes;
    let mut anatomy = 0;
    let mut frame = 0;
    let mut wheel = 0;
    let mut constraints = 0;
    let mut coverage = 0;
    let canvas = scene.canvas;
    if let Some(v) = canvas {
        let pts = shapes
            .iter()
            .flat_map(|s| [(s.b.left(), s.b.top()), (s.b.right(), s.b.bottom())])
            .collect::<Vec<_>>();
        if let Some(b) = Bounds::from_points(&pts, Transform::default()) {
            coverage += 5 * i32::from(b.w > 0.45 * v.w && b.h > 0.45 * v.h);
            coverage += 5 * i32::from(
                b.left() >= v.left() - 1.
                    && b.right() <= v.right() + 1.
                    && b.top() >= v.top() - 1.
                    && b.bottom() <= v.bottom() + 1.,
            );
        }
        constraints += i32::from(
            variant["width"].as_f64() == Some(v.w) && variant["height"].as_f64() == Some(v.h),
        );
        let side = variant["sun"] == "left";
        constraints += i32::from(
            shapes
                .iter()
                .any(|s| s.round && s.b.y < v.y - v.h * 0.2 && (s.b.x < v.x) == side),
        );
        constraints +=
            i32::from(shapes.iter().any(|s| {
                !s.line && s.b.w > s.b.h && s.b.y < v.y - v.h * 0.2 && (s.b.x < v.x) != side
            }));
    }
    if let Some((l, r)) = wheels(shapes) {
        wheel = 15;
        let mid = (l.x + r.x) / 2.;
        let y = (l.y + r.y) / 2.;
        let rad = (l.radius() + r.radius()) / 2.;
        let colored = |s: &Shape, key: &str| {
            variant[key]
                .as_str()
                .is_some_and(|c| s.color.split_whitespace().any(|v| v == c))
        };
        let structural = |s: &Shape| {
            !s.round
                && s.b.top() < y - 0.4 * rad
                && s.b.bottom() >= y - 0.35 * rad
                && s.b.w >= 0.55 * rad
                && s.b.x >= l.x
                && s.b.x <= r.x
        };
        for hub in [l, r] {
            frame += 5 * i32::from(shapes.iter().any(|s| {
                structural(s) && s.b.left() <= hub.x + 0.4 * rad && s.b.right() >= hub.x - 0.4 * rad
            }));
            let spokes = shapes
                .iter()
                .filter(|s| {
                    s.line
                        && (s.b.x - hub.x).hypot(s.b.y - hub.y) < 0.7 * rad
                        && (0.65..=1.2).contains(&(s.b.w.hypot(s.b.h) / rad))
                })
                .count();
            constraints += i32::from(variant["spokes"] == spokes);
        }
        constraints += i32::from(shapes.iter().any(|s| structural(s) && colored(s, "frame")));
        constraints += i32::from(
            shapes
                .iter()
                .any(|s| s.line && s.b.w > r.x - l.x && s.b.y >= y + 0.9 * rad),
        );
        let body = shapes
            .iter()
            .map(|s| s.b)
            .filter(|b| {
                b.y < y - 1.1 * rad
                    && (b.x - mid).abs() < 1.65 * rad
                    && b.w > 1.1 * rad
                    && b.h > 0.65 * rad
                    && (0.7..3.2).contains(&(b.w / b.h))
            })
            .max_by(|a, b| (a.w * a.h).total_cmp(&(b.w * b.h)));
        if let Some(body) = body {
            anatomy += 6;
            if let Some(head) = shapes
                .iter()
                .map(|s| s.b)
                .filter(|b| {
                    b.y < body.y - body.h * 0.35
                        && b.y > body.y - 3.5 * rad
                        && (b.x - body.x).abs() < body.w
                        && b.w >= 0.3 * rad
                        && b.w < body.w * 0.8
                        && (0.65..1.45).contains(&(b.w / b.h))
                })
                .max_by(|a, b| a.w.total_cmp(&b.w))
            {
                anatomy += 5;
                constraints += i32::from(shapes.iter().any(|s| {
                    s.b.y < head.top()
                        && (s.b.x - head.x).abs() < head.w * 0.6
                        && head.top() - s.b.y < head.h
                }));
                if let Some(beak) = shapes.iter().find(|s| {
                    let b = s.b;
                    b.h > 0.
                        && b.w >= head.w
                        && b.w > 2. * b.h
                        && (b.y - head.y).abs() < head.h
                        && (b.x - head.x).abs() > head.w / 2.
                        && (b.x - head.x).abs() < b.w / 2. + head.w
                }) {
                    anatomy += 6;
                    constraints += i32::from((beak.b.x < head.x) == (variant["facing"] == "left"))
                        + i32::from(colored(beak, "beak"));
                    if shapes.iter().any(|s| {
                        s.b.y > beak.b.y
                            && s.b.y < beak.b.y + head.h
                            && (s.b.x - beak.b.x).abs() < beak.b.w / 2.
                            && s.b.w >= head.w * 0.6
                            && s.b.h > 0.15 * head.h
                    }) {
                        anatomy += 3
                    }
                }
            }
        }
    }
    if variant.is_null() {
        constraints = 10 * i32::from(!shapes.is_empty())
    }
    let bars = json!({"validity":if canvas.is_some(){15}else{8},"complete":10,"richness":shapes.len().min(10),"wheels":wheel,"frame":frame,"anatomy":anatomy,"composition":coverage,"constraints":constraints});
    let total = bars
        .as_object()
        .unwrap()
        .values()
        .map(|x| x.as_f64().unwrap())
        .sum();
    let mut g = Grade::new(total, json!({"breakdown":bars,"variant":variant}));
    g.safe = Some(scene.safe);
    g
}
pub(super) fn score(c: &[Call], a: &[Reply]) -> Grade {
    match parse(&a[0].text) {
        Ok(scene) => evaluate(scene, &c[0].meta),
        Err(_) => {
            let mut grade = Grade::new(
                0.,
                json!({"invalid":true,"breakdown":{"validity":0,"complete":0,"richness":0,"wheels":0,"frame":0,"anatomy":0,"composition":0,"constraints":0},"variant":c[0].meta}),
            );
            grade.safe = Some(EMPTY.into());
            grade
        }
    }
}
pub(super) fn archive(
    db: &rusqlite::Connection,
    id: i64,
    raw: &str,
    g: &Grade,
    ts: &str,
) -> Result<i64> {
    let dir = format!("data/artifacts/pelican/{}", &ts[..10]);
    std::fs::create_dir_all(&dir)?;
    let mut preview = 0;
    let score = json!({"score":g.score,"status":g.status,"details":g.details}).to_string();
    for (suffix, data) in [
        ("raw.svg", raw),
        ("safe.svg", g.safe.as_deref().unwrap()),
        ("score.json", &score),
    ] {
        if suffix == "raw.svg" && raw.len() > LIMIT {
            continue;
        }
        let path = format!("{dir}/{id}.{suffix}");
        std::fs::write(&path, data)?;
        db.execute(
            "INSERT INTO artifacts(ts,path,hash,size_bytes) VALUES (?,?,?,?)",
            rusqlite::params![
                ts,
                path,
                blake3::hash(data.as_bytes()).to_hex().as_str(),
                data.len()
            ],
        )?;
        if suffix == "safe.svg" {
            preview = db.last_insert_rowid()
        }
    }
    Ok(preview)
}
