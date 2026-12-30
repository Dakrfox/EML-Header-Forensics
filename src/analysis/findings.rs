use super::{
    authentication::Authentication, domain, identities::Identities, mime::Body, privacy::Censor,
    received::Hop, route,
};
use crate::model::{Cell, Table};

const MAX_PER_KIND: usize = 50;

type Finding = (String, String);

fn reply_to(identities: &Identities) -> Option<Finding> {
    let from = identities.sender_domain()?;
    let other = identities
        .get("Reply-To")?
        .domains
        .iter()
        .find(|d| !domain::aligned(d, from))?;
    Some((
        format!("Reply-To uses a different domain ({other}) than From ({from})"),
        "Identities row 5".to_owned(),
    ))
}

fn unverifiable(auth: &Authentication) -> Option<Finding> {
    let id = auth.unverifiable.as_ref()?;
    Some((
        format!(
            "There is an Authentication-Results that cannot be attributed to the receiver (authserv-id: {id})"
        ),
        "Authentication row 2".to_owned(),
    ))
}

fn anchors(body: &Body) -> Vec<Finding> {
    body.content
        .anchors
        .iter()
        .map(|(shown, target)| {
            (
                format!("The text of a link shows {shown} but points to {target}"),
                "Email body (see IOCs)".to_owned(),
            )
        })
        .take(MAX_PER_KIND)
        .collect()
}

fn pixels(body: &Body) -> impl Iterator<Item = Finding> + '_ {
    body.content.pixels.iter().take(MAX_PER_KIND).map(|src| {
        (
            format!("1x1 pixel image in the body: {src}"),
            "Email body".to_owned(),
        )
    })
}

fn timing(hops: &[Hop]) -> impl Iterator<Item = Finding> {
    route::deltas(hops)
        .into_iter()
        .enumerate()
        .filter_map(|(i, delta)| {
            let text = match delta? {
                d if d < 0 => "The time goes backwards compared with the previous hop",
                d if d > 3600 => "More than 1 hour passes since the previous hop",
                _ => return None,
            };
            Some((
                format!("{text} (hop {})", i + 1),
                format!("Route row {}", i + 2),
            ))
        })
        .take(MAX_PER_KIND)
}

fn authentication(auth: &Authentication<'_>, from: Option<&str>) -> impl Iterator<Item = Finding> {
    auth.rows(from)
        .into_iter()
        .enumerate()
        .filter(|(_, f)| f.mechanism != "ARC" && !f.result.is_empty() && f.result != "pass")
        .map(|(i, f)| {
            (
                format!("{}: the receiver reports {}", f.mechanism, f.result),
                format!("Authentication row {}", i + 2),
            )
        })
}

pub fn table(
    identities: &Identities,
    hops: &[Hop],
    auth: &Authentication,
    body: &Body,
    censor: &Censor,
) -> Table {
    let mut table = Table::new(
        "Findings",
        &[
            "#",
            "Finding",
            "Evidence (sheet and row)",
            "Status",
            "Confidence",
            "ATT&CK",
            "Notes",
        ],
    );
    let all = reply_to(identities)
        .into_iter()
        .chain(unverifiable(auth))
        .chain(anchors(body))
        .chain(pixels(body))
        .chain(timing(hops))
        .chain(authentication(auth, identities.sender_domain()));
    for (i, (text, evidence)) in all.enumerate() {
        table.push(vec![
            Cell::auto((i + 1).to_string()),
            Cell::suggested(censor.clean(&text)),
            Cell::suggested(evidence),
            Cell::suggested("Hypothesis"),
            Cell::analyst(),
            Cell::analyst(),
            Cell::analyst(),
        ]);
    }
    table
}
