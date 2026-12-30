use super::{Warning, hashes, links, privacy::Censor};
use mail_parser::MessageParser;

const BUDGET: usize = 200 * 1024 * 1024;

pub struct Attachment {
    pub name: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

#[derive(Default)]
pub struct Body {
    pub attachments: Vec<Attachment>,
    pub content: links::Content,
}

pub fn parse(bytes: &[u8], censor: &mut Censor, warnings: &mut Vec<Warning>) -> Body {
    let mut body = Body::default();
    let parser = MessageParser::new().max_header_size(usize::MAX);
    let Some(message) = parser.parse(bytes) else {
        warnings.push(Warning::error("The MIME body could not be read"));
        return body;
    };
    let mut spent = 0usize;
    for part in message.parts() {
        if part.is_multipart() {
            continue;
        }
        let is_attachment = part.is_attachment() || part.attachment_name().is_some();
        if !is_attachment && !part.is_text() {
            continue;
        }
        spent = spent.saturating_add(part.raw_body().len());
        if spent > BUDGET {
            warnings.push(Warning::new("Body too large: some parts were not analyzed"));
            break;
        }
        let origin = if is_attachment {
            let data = part.decoded();
            body.attachments.push(Attachment {
                name: part.attachment_name().unwrap_or("").to_owned(),
                md5: hashes::md5(&data),
                sha1: hashes::sha1(&data),
                sha256: hashes::sha256(&data),
            });
            Some(body.attachments.len())
        } else {
            None
        };
        if let Some(text) = part.text() {
            censor.learn(&text);
            let is_html = part.is_content_type("text", "html");
            body.content.analyze(&text, is_html, origin);
        }
    }
    if body.content.truncated {
        warnings.push(Warning::new("Too many links: the list was truncated"));
    }
    body
}
