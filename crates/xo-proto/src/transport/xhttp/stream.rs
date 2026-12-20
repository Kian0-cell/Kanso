//! XHTTP `stream-up` and `stream-one` path normalization helpers.

/// Normalize `stream-one` POST path ensuring a trailing `/` (required by Xray-core).
#[must_use]
pub fn stream_one_path(base_path: &str) -> String {
    let trimmed = base_path.trim();
    if trimmed.is_empty() {
        return "/".into();
    }
    let with_lead = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    if with_lead.ends_with('/') {
        with_lead
    } else {
        format!("{with_lead}/")
    }
}

/// Build `stream-up` POST path: `/{path}/{uuid}`.
#[must_use]
pub fn stream_up_post_path(base_path: &str, session_uuid: &str) -> String {
    super::packet_up::session_get_path(base_path, session_uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_one_always_has_trailing_slash() {
        assert_eq!(stream_one_path("/xhttp"), "/xhttp/");
        assert_eq!(stream_one_path("xhttp"), "/xhttp/");
        assert_eq!(stream_one_path("/xhttp/"), "/xhttp/");
        assert_eq!(stream_one_path(""), "/");
    }
}
