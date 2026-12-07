//! Bounded, unnormalised MIME evidence. JSON framing and generated notices share the budget.
use mail_parser::{Message, MimeHeaders, PartType};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    io,
};

// Identity is local to this parsed tree and never dereferenced or retained beyond the build.
// Construct membership once per Message, then reuse it in every capacity-allocation pass.
struct AttachmentIds<'m>(HashMap<*const Message<'m>, HashSet<u32>>);

impl<'m> AttachmentIds<'m> {
    fn new(message: &Message<'m>) -> Self {
        let mut ids = HashMap::new();
        let mut pending = vec![message];
        while let Some(message) = pending.pop() {
            ids.insert(
                std::ptr::from_ref(message),
                message.attachments.iter().copied().collect(),
            );
            for part in &message.parts {
                if let PartType::Message(nested) = &part.body {
                    pending.push(nested);
                }
            }
        }
        Self(ids)
    }
}

#[derive(Default, Serialize)]
struct Metadata {
    schema_version: u8,
    truncated: bool,
    source_body_utf8_bytes: usize,
    retained_body_utf8_bytes: usize,
    omitted_headers: usize,
    omitted_plain_parts: usize,
    omitted_html_parts: usize,
    omitted_attachments: usize,
    decode_problem_parts: usize,
}

#[derive(Default, Serialize)]
struct MailData {
    headers: Vec<Value>,
    plain_parts: Vec<Value>,
    html_parts: Vec<Value>,
    attachments: Vec<Value>,
}

#[derive(Serialize)]
struct Document {
    agent_metadata: Metadata,
    mail: MailData,
}

#[derive(Default)]
struct Section {
    values: Vec<Value>,
    limit: usize,
    used: usize,
    cut: bool,
    total: usize,
}

fn prefix(value: &str, limit: usize) -> &str {
    let mut end = value.len().min(limit);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

impl Section {
    fn push(&mut self, mut value: Value, variable: &[&str]) -> io::Result<()> {
        let remaining = self.limit.saturating_sub(self.used);
        loop {
            let size = serde_json::to_vec(&value).map_err(io::Error::other)?.len() + 1;
            if size <= remaining {
                self.used += size;
                self.values.push(value);
                return Ok(());
            }
            self.cut = true;
            let key = variable
                .iter()
                .copied()
                .filter(|key| value[*key].as_str().is_some_and(|s| !s.is_empty()))
                .max_by_key(|key| value[*key].as_str().map_or(0, str::len));
            let Some(key) = key else { return Ok(()) };
            if let Some(text) = value[key].as_str() {
                let shorter = prefix(text, text.len().saturating_sub(size - remaining)).to_string();
                value[key] = json!(shorter);
            }
        }
    }
}

struct Collector {
    sections: [Section; 4],
    source_body_bytes: usize,
    decode_problems: usize,
    max_bytes: usize,
}

impl Collector {
    fn collect(
        message: &Message<'_>,
        headers: &HashMap<String, Vec<String>>,
        limits: [usize; 4],
        max_bytes: usize,
        attachment_ids: &AttachmentIds<'_>,
    ) -> io::Result<Self> {
        let mut collector = Self {
            sections: limits.map(|limit| Section {
                limit,
                ..Section::default()
            }),
            source_body_bytes: 0,
            decode_problems: 0,
            max_bytes,
        };
        for (name, values) in headers {
            for value in values {
                collector.header("root", name, value)?;
            }
        }
        collector.message(message, "root", false, attachment_ids)?;
        Ok(collector)
    }

    fn header(&mut self, scope: &str, name: &str, value: &str) -> io::Result<()> {
        let section = &mut self.sections[0];
        section.total += 1;
        if section.limit.saturating_sub(section.used) < 48 {
            section.cut = true;
            return Ok(());
        }
        section.cut |= name.len() > self.max_bytes || value.len() > self.max_bytes;
        section.push(
            json!({
                "scope": scope, "name": prefix(name, self.max_bytes),
                "value": prefix(value, self.max_bytes)
            }),
            &["value", "name"],
        )
    }

    fn message<'m>(
        &mut self,
        message: &Message<'m>,
        scope: &str,
        nested: bool,
        attachment_ids: &AttachmentIds<'m>,
    ) -> io::Result<()> {
        // Explicit continuations avoid growing the call stack for parsed nested mail.
        let mut stack = vec![(message, scope.to_string(), nested, 0)];
        while let Some((message, scope, nested, index)) = stack.pop() {
            if nested && index == 0 {
                for header in message.headers() {
                    let raw = message
                        .raw_message
                        .get(header.offset_start as usize..header.offset_end as usize)
                        .ok_or_else(|| io::Error::other("AI nested header offset invalid"))?;
                    // Bound conversion even for malformed UTF-8 headers from an attached message.
                    let mut end = raw.len().min(self.max_bytes);
                    if let Err(error) = std::str::from_utf8(&raw[..end])
                        && error.error_len().is_none()
                    {
                        end = error.valid_up_to();
                    }
                    self.sections[0].cut |= end < raw.len();
                    let value = String::from_utf8_lossy(&raw[..end]);
                    self.header(&scope, header.name.as_str(), &value)?;
                }
            }
            let Some(part) = message.parts.get(index) else {
                continue;
            };
            stack.push((message, scope.clone(), false, index + 1));
            let id = format!("{scope}/{index}");
            let ids = attachment_ids
                .0
                .get(&std::ptr::from_ref(message))
                .ok_or_else(|| io::Error::other("AI attachment membership missing"))?;
            let content_type = part.content_type();
            let filename = part.attachment_name();
            let attached = filename.is_some()
                || part
                    .content_disposition()
                    .is_some_and(|d| d.c_type.eq_ignore_ascii_case("attachment"))
                || ids.contains(&(index as u32));
            let plain = content_type.is_none_or(|ct| {
                ct.c_type.eq_ignore_ascii_case("text")
                    && ct
                        .c_subtype
                        .as_deref()
                        .is_none_or(|s| s.eq_ignore_ascii_case("plain"))
            });
            let html = content_type.is_some_and(|ct| {
                ct.c_type.eq_ignore_ascii_case("text")
                    && ct
                        .c_subtype
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("html"))
            });
            if part.is_encoding_problem {
                self.decode_problems += 1;
            }
            let text = if !part.is_encoding_problem {
                match &part.body {
                    PartType::Text(text) if plain => Some((1, text.as_ref())),
                    PartType::Html(text) if html => Some((2, text.as_ref())),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((kind, text)) = text {
                self.source_body_bytes = self
                    .source_body_bytes
                    .checked_add(text.len())
                    .ok_or_else(|| io::Error::other("AI source size overflow"))?;
                let section = &mut self.sections[kind];
                section.total += 1;
                if section.limit.saturating_sub(section.used) >= 80 {
                    section.cut |= text.len() > self.max_bytes;
                    section.push(
                        json!({
                            "part_id": id, "scope": scope, "is_attachment": attached,
                            "content": prefix(text, self.max_bytes)
                        }),
                        &["content"],
                    )?;
                } else {
                    section.cut = true;
                }
            }
            if attached || (text.is_none() && !part.is_multipart()) {
                let section = &mut self.sections[3];
                section.total += 1;
                if section.limit.saturating_sub(section.used) >= 120 {
                    let type_name = content_type.map_or("text", |ct| ct.c_type.as_ref());
                    let subtype = content_type
                        .and_then(|ct| ct.c_subtype.as_deref())
                        .unwrap_or("plain");
                    let disposition = part
                        .content_disposition()
                        .map_or("", |ct| ct.c_type.as_ref());
                    let content_id = part.content_id().unwrap_or("");
                    let filename = filename.unwrap_or("");
                    section.cut |= [type_name, subtype, disposition, content_id, filename]
                        .iter()
                        .any(|value| value.len() > self.max_bytes);
                    section.push(json!({
                        "part_id": id, "scope": scope,
                        "filename": prefix(filename, self.max_bytes),
                        "mime_type": prefix(type_name, self.max_bytes),
                        "mime_subtype": prefix(subtype, self.max_bytes),
                        "disposition": prefix(disposition, self.max_bytes),
                        "content_id": prefix(content_id, self.max_bytes),
                        "encoding": format!("{:?}", part.encoding),
                        "decoded_bytes": part.len(),
                        "size_kind": if part.is_text() {"decoded_utf8"} else if part.is_message() {"nested_message"} else {"decoded_binary"},
                        "transfer_body_bytes": part.offset_end.saturating_sub(part.offset_body),
                        "decode_problem": part.is_encoding_problem
                    }), &["filename", "content_id", "disposition", "mime_type", "mime_subtype"])?;
                } else {
                    section.cut = true;
                }
            }
            if let PartType::Message(nested) = &part.body {
                stack.push((nested, id, true, 0));
            }
        }
        Ok(())
    }

    fn finish(self) -> Document {
        let [headers, plain, html, attachments] = self.sections;
        let retained_body = plain
            .values
            .iter()
            .chain(&html.values)
            .filter_map(|record| record["content"].as_str())
            .map(str::len)
            .sum();
        Document {
            agent_metadata: Metadata {
                schema_version: 1,
                truncated: headers.cut || plain.cut || html.cut || attachments.cut,
                source_body_utf8_bytes: self.source_body_bytes,
                retained_body_utf8_bytes: retained_body,
                omitted_headers: headers.total - headers.values.len(),
                omitted_plain_parts: plain.total - plain.values.len(),
                omitted_html_parts: html.total - html.values.len(),
                omitted_attachments: attachments.total - attachments.values.len(),
                decode_problem_parts: self.decode_problems,
            },
            mail: MailData {
                headers: headers.values,
                plain_parts: plain.values,
                html_parts: html.values,
                attachments: attachments.values,
            },
        }
    }
}

pub fn build_mail_input(
    message: &Message<'_>,
    headers: &HashMap<String, Vec<String>>,
    max_bytes: usize,
) -> io::Result<String> {
    // Reserve the largest possible numeric notice, not an estimate of raw text length.
    let reserved = Document {
        agent_metadata: Metadata {
            schema_version: 1,
            truncated: false,
            source_body_utf8_bytes: usize::MAX,
            retained_body_utf8_bytes: usize::MAX,
            omitted_headers: usize::MAX,
            omitted_plain_parts: usize::MAX,
            omitted_html_parts: usize::MAX,
            omitted_attachments: usize::MAX,
            decode_problem_parts: usize::MAX,
        },
        mail: MailData::default(),
    };
    let overhead = serde_json::to_vec(&reserved)
        .map_err(io::Error::other)?
        .len();
    let budget = max_bytes
        .checked_sub(overhead)
        .ok_or_else(|| io::Error::other("AI budget cannot contain framing"))?;
    // At most four bounded sections are materialised, never a full unbounded mail copy.
    // Keep an exactly fitting document intact rather than cutting for conservative framing.
    let attachment_ids = AttachmentIds::new(message);
    let measured =
        Collector::collect(message, headers, [max_bytes; 4], max_bytes, &attachment_ids)?;
    let header_size = measured.sections[0].used.min(budget);
    let attachment_size = measured.sections[3].used.min(budget);
    let has_plain = measured.sections[1].total > 0;
    let has_html = measured.sections[2].total > 0;
    let full = measured.finish();
    let serialized = serde_json::to_string(&full).map_err(io::Error::other)?;
    if !full.agent_metadata.truncated && serialized.len() <= max_bytes {
        return Ok(serialized);
    }
    drop(serialized);
    drop(full);
    let (header_budget, attachment_budget) = if header_size + attachment_size <= budget {
        (header_size, attachment_size)
    } else {
        let attachment = attachment_size.min(budget - header_size.min(budget / 2));
        (header_size.min(budget - attachment), attachment)
    };
    let body_budget = budget - header_budget - attachment_budget;
    let both = has_plain && has_html;
    let plain_budget = if both {
        body_budget / 2
    } else if has_plain {
        body_budget
    } else {
        0
    };
    let html_budget = body_budget - plain_budget;
    let mut collected = Collector::collect(
        message,
        headers,
        [header_budget, plain_budget, html_budget, attachment_budget],
        max_bytes,
        &attachment_ids,
    )?;
    let spare = body_budget - collected.sections[1].used - collected.sections[2].used;
    if spare > 0 && (collected.sections[1].cut ^ collected.sections[2].cut) {
        let plain = collected.sections[1].used + if collected.sections[1].cut { spare } else { 0 };
        let html = collected.sections[2].used + if collected.sections[2].cut { spare } else { 0 };
        collected = Collector::collect(
            message,
            headers,
            [header_budget, plain, html, attachment_budget],
            max_bytes,
            &attachment_ids,
        )?;
    }
    let document = collected.finish();
    let serialized = serde_json::to_string(&document).map_err(io::Error::other)?;
    if serialized.len() > max_bytes {
        return Err(io::Error::other("AI input budget invariant violated"));
    }
    if document.agent_metadata.truncated {
        crate::printdaytimeln!(
            crate::init::LOG_INFO,
            "[ai] input truncated reason=capacity limit bytes={} limit={} source_body_bytes={} retained_body_bytes={}",
            serialized.len(),
            max_bytes,
            document.agent_metadata.source_body_utf8_bytes,
            document.agent_metadata.retained_body_utf8_bytes
        );
    }
    Ok(serialized)
}

#[cfg(test)]
#[path = "ai_input_tests.rs"]
mod tests;
