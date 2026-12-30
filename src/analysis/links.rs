use super::{
    domain,
    html::{self, Piece, Tag, entities},
    truncate, urls,
};
use std::collections::HashSet;

const MAX_LINKS: usize = 1_000;
const MAX_LINK_TEXT: usize = 2_000;
const MAX_TARGETS: usize = 100_000;

pub struct Link {
    pub url: String,
    pub attachment: Option<usize>,
}

#[derive(Default)]
pub struct Content {
    pub links: Vec<Link>,
    pub emails: Vec<(String, Option<usize>)>,
    pub anchors: Vec<(String, String)>,
    pub targets: HashSet<String>,
    pub spoofed: Vec<(String, Option<usize>)>,
    pub pixels: Vec<String>,
    pub truncated: bool,
    seen: HashSet<String>,
    deceptions: HashSet<String>,
}

struct Anchor {
    target: String,
    text: String,
    spans: Vec<(usize, usize)>,
}

#[derive(Default)]
struct SetAside {
    attributes: Vec<(usize, usize)>,
    fakes: Vec<(usize, usize)>,
    breaks: HashSet<usize>,
}

impl Content {
    pub fn analyze(&mut self, text: &str, is_html: bool, attachment: Option<usize>) {
        if !is_html {
            self.search(text, attachment);
            return;
        }
        let set_aside = self.analyze_html(text, attachment);
        let (rest, fake) = split(text, set_aside);
        self.record_spoofed(&entities(&fake), attachment);
        self.search(&entities(&rest), attachment);
    }

    fn search(&mut self, text: &str, attachment: Option<usize>) {
        for (i, f) in urls::ranges(text) {
            self.record_url(&text[i..f], attachment);
        }
        for email in emails(text) {
            if self.is_new(&email) {
                self.emails.push((email, attachment));
            }
        }
    }

    fn record_url(&mut self, url: &str, attachment: Option<usize>) {
        let url = urls::sanitize(url);
        if self.is_new(&url) {
            self.links.push(Link { url, attachment });
        }
    }

    fn record_spoofed(&mut self, text: &str, attachment: Option<usize>) {
        let words = text.split_whitespace().filter_map(domain_in_word);
        let urls = urls::ranges(text).filter_map(|(i, f)| urls::host(&text[i..f]));
        for d in words.chain(urls) {
            if self.spoofed.len() < MAX_LINKS && self.deceptions.insert(format!("text:{d}")) {
                self.spoofed.push((d, attachment));
            }
        }
    }

    fn is_new(&mut self, value: &str) -> bool {
        if self.seen.len() >= MAX_LINKS {
            self.truncated = true;
            return false;
        }
        self.seen.insert(value.to_owned())
    }

    fn analyze_html(&mut self, text: &str, attachment: Option<usize>) -> SetAside {
        let base = html::pieces(text)
            .find_map(|p| match p {
                Piece::Open(e) if e.name == "base" => e.attribute("href"),
                _ => None,
            })
            .and_then(|v| urls::resolve(&entities(v), None));
        let mut set_aside = SetAside::default();
        let mut open: Option<Anchor> = None;
        for piece in html::pieces(text) {
            match piece {
                Piece::Text(from, t) => {
                    if let Some(a) = open.as_mut() {
                        a.spans.push((from, from + t.len()));
                        append_text(&mut a.text, t);
                    }
                }
                Piece::Open(e) => {
                    if matches!(e.name.as_str(), "a" | "area") {
                        self.close(&mut open, &mut set_aside);
                    }
                    let target = self.url_attributes(text, &e, &base, &mut set_aside, attachment);
                    if e.name == "a" {
                        open = target.map(|target| Anchor {
                            target,
                            text: String::new(),
                            spans: Vec::new(),
                        });
                    }
                    self.pixel(&e);
                    separate_block(&mut open, &e.name);
                }
                Piece::Close(name) if name == "a" => {
                    self.close(&mut open, &mut set_aside);
                }
                Piece::Close(name) => separate_block(&mut open, &name),
            }
        }
        let mut leftover = SetAside::default();
        self.close(&mut open, &mut leftover);
        set_aside
    }

    fn url_attributes(
        &mut self,
        text: &str,
        tag: &Tag<'_>,
        base: &Option<String>,
        set_aside: &mut SetAside,
        attachment: Option<usize>,
    ) -> Option<String> {
        let wanted = match tag.name.as_str() {
            "a" | "area" | "link" => "href",
            "img" | "iframe" => "src",
            "form" => "action",
            _ => return None,
        };
        let value = tag.attribute(wanted)?;
        let url = urls::resolve(&entities(value), base.as_deref())?;
        let from = value.as_ptr() as usize - text.as_ptr() as usize;
        set_aside.attributes.push((from, from + value.len()));
        self.record_url(&url, attachment);
        if !matches!(tag.name.as_str(), "a" | "area") {
            return None;
        }
        if let Some(host) = urls::host(&url)
            && self.targets.len() < MAX_TARGETS
        {
            self.targets
                .insert(domain::organizational(&host).to_owned());
        }
        Some(url)
    }

    fn pixel(&mut self, tag: &Tag<'_>) {
        if tag.name != "img" || self.pixels.len() >= 100 {
            return;
        }
        let is_one = |a| {
            tag.attribute(a)
                .is_some_and(|v| matches!(v.trim(), "1" | "1px"))
        };
        if is_one("width") && is_one("height") {
            let src = entities(tag.attribute("src").unwrap_or(""));
            self.pixels.push(urls::sanitize(&src));
        }
    }

    fn close(&mut self, open: &mut Option<Anchor>, set_aside: &mut SetAside) {
        let Some(mut anchor) = open.take() else {
            return;
        };
        let visible = entities(&anchor.text).replace(invisible, "");
        if let Some(found) = deception(&visible, &anchor.target) {
            set_aside
                .breaks
                .extend(anchor.spans.last().map(|(_, f)| *f));
            set_aside.fakes.append(&mut anchor.spans);
            if self.anchors.len() < MAX_LINKS && self.deceptions.insert(format!("{found:?}")) {
                self.anchors.push(found);
            }
        }
    }
}

fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{AD}' | '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}'
    )
}

fn append_text(target: &mut String, chunk: &str) {
    if target.len() >= MAX_LINK_TEXT {
        return;
    }
    if chunk.starts_with(char::is_whitespace) && !target.ends_with(' ') {
        target.push(' ');
    }
    for (i, word) in chunk.split_whitespace().enumerate() {
        if target.len() >= MAX_LINK_TEXT {
            return;
        }
        if i > 0 {
            target.push(' ');
        }
        target.push_str(truncate(word, MAX_LINK_TEXT));
    }
    if chunk.ends_with(char::is_whitespace) && !target.ends_with(' ') {
        target.push(' ');
    }
}

fn separate_block(open: &mut Option<Anchor>, name: &str) {
    let block = matches!(name, "br" | "p" | "div" | "td" | "tr" | "li" | "table");
    if let Some(a) = open.as_mut()
        && block
        && a.text.len() < MAX_LINK_TEXT
    {
        a.text.push(' ');
    }
}

fn split(html: &str, set_aside: SetAside) -> (String, String) {
    let mut fake = String::new();
    for &(i, f) in &set_aside.fakes {
        fake.push_str(&html[i..f]);
        if set_aside.breaks.contains(&f) {
            fake.push(' ');
        }
    }
    let mut remove = set_aside.attributes;
    remove.extend(set_aside.fakes);
    remove.sort_unstable();
    let mut rest = String::with_capacity(html.len());
    let mut previous = 0;
    for (i, f) in remove {
        if i >= previous {
            rest.push_str(&html[previous..i]);
            rest.push(' ');
        }
        previous = previous.max(f);
    }
    rest.push_str(&html[previous..]);
    (rest, fake)
}

fn deception(text: &str, href: &str) -> Option<(String, String)> {
    let target = domain::normalize(&urls::host(href)?)?;
    let shown = text.split_whitespace().find_map(domain_in_word)?;
    (!domain::aligned(&shown, &target)).then_some((shown, target))
}

fn domain_in_word(w: &str) -> Option<String> {
    let w = w.trim_matches(['(', ')', '<', '>', ',', ':', ';', '!', '?', '.']);
    let host = urls::host(w).unwrap_or_else(|| {
        let without_path = w.split('/').next().unwrap_or(w);
        without_path
            .rsplit('@')
            .next()
            .unwrap_or(without_path)
            .to_owned()
    });
    let d = domain::normalize(&host)?;
    let known = psl::suffix(d.as_bytes()).is_some_and(|s| s.is_known());
    let is_file = [".zip", ".mov", ".pdf", ".doc", ".exe"]
        .iter()
        .any(|e| d.ends_with(e));
    (known && !is_file).then_some(d)
}

fn emails(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_alphanumeric() || "._+-@".contains(c)))
        .filter(|w| w.len() <= 320)
        .filter_map(|w| {
            let w = w.trim_matches(['.', '-']);
            let (local, dom) = w.split_once('@')?;
            let dom = domain::normalize(dom)?;
            (!local.is_empty()).then(|| format!("{local}@{dom}"))
        })
}
