use super::profile_model::{ProfileDocument, is_valid_iso_date};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashSet;
use uuid::Uuid;

pub const PROFILE_SEARCH_BATCH_SIZE: u32 = 50;
pub const MAX_PROFILE_SEARCH_SCAN: u32 = 10_000;
pub const MAX_PROFILE_SEARCH_PLAINTEXT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_PROFILE_SEARCH_QUERY_CHARS: usize = 128;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileSearchFilters {
    pub relationship_category: Option<String>,
    pub favorite: Option<bool>,
    pub tags: Vec<String>,
    pub occupation: Option<String>,
    pub organization: Option<String>,
    pub city: Option<String>,
    pub has_photo: Option<bool>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub modified_after: Option<String>,
    pub modified_before: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileSearchRequest {
    pub query: Option<String>,
    pub filters: ProfileSearchFilters,
    pub sort: String,
    pub cursor: Option<String>,
}

impl Default for ProfileSearchRequest {
    fn default() -> Self {
        Self {
            query: None,
            filters: ProfileSearchFilters::default(),
            sort: "updated_newest".to_owned(),
            cursor: None,
        }
    }
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ProfileSearchCriteria {
    pub query: Option<String>,
    pub filters: ProfileSearchFilters,
    pub sort: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchCursor {
    pub after_id: String,
    pub scanned_count: u32,
    pub scanned_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchCursorError {
    Invalid,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorEnvelope {
    after_id: String,
    scanned_count: u32,
    scanned_bytes: u64,
    mac: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchValidationError {
    Invalid,
    TooLarge,
}

pub fn normalize_request(
    mut request: ProfileSearchRequest,
) -> Result<(ProfileSearchCriteria, Option<String>), SearchValidationError> {
    normalize_optional(&mut request.query, MAX_PROFILE_SEARCH_QUERY_CHARS)?;
    let query = request.query.take();
    normalize_optional(&mut request.filters.relationship_category, 64)?;
    normalize_optional(&mut request.filters.occupation, 160)?;
    normalize_optional(&mut request.filters.organization, 160)?;
    normalize_optional(&mut request.filters.city, 128)?;
    normalize_date_filter(&mut request.filters.created_after)?;
    normalize_date_filter(&mut request.filters.created_before)?;
    normalize_date_filter(&mut request.filters.modified_after)?;
    normalize_date_filter(&mut request.filters.modified_before)?;

    for (start, end) in [
        (
            request.filters.created_after.as_ref(),
            request.filters.created_before.as_ref(),
        ),
        (
            request.filters.modified_after.as_ref(),
            request.filters.modified_before.as_ref(),
        ),
    ] {
        if matches!((start, end), (Some(start), Some(end)) if start > end) {
            return Err(SearchValidationError::Invalid);
        }
    }

    if request.filters.tags.len() > 30 {
        return Err(SearchValidationError::Invalid);
    }
    let mut seen_tags = HashSet::new();
    let mut tags = Vec::with_capacity(request.filters.tags.len());
    for mut tag in request.filters.tags {
        tag = tag.trim().to_owned();
        validate_text(&tag, 48)?;
        if tag.is_empty() {
            return Err(SearchValidationError::Invalid);
        }
        let normalized = tag.to_lowercase();
        if seen_tags.insert(normalized.clone()) {
            tags.push(normalized);
        }
    }
    request.filters.tags = tags;

    const SORTS: [&str; 7] = [
        "name_asc",
        "name_desc",
        "created_newest",
        "created_oldest",
        "updated_newest",
        "updated_oldest",
        "favorites_first",
    ];
    if !SORTS.contains(&request.sort.as_str()) {
        return Err(SearchValidationError::Invalid);
    }
    if request
        .cursor
        .as_ref()
        .is_some_and(|cursor| cursor.len() > 512)
    {
        return Err(SearchValidationError::TooLarge);
    }

    Ok((
        ProfileSearchCriteria {
            query,
            filters: request.filters,
            sort: request.sort,
        },
        request.cursor,
    ))
}

pub fn matches(document: &ProfileDocument, criteria: &ProfileSearchCriteria) -> bool {
    if let Some(query) = criteria.query.as_ref()
        && !searchable_values(document)
            .into_iter()
            .any(|value| value.to_lowercase().contains(query))
    {
        return false;
    }

    let filters = &criteria.filters;
    let personal = &document.fields.personal;
    let professional = &document.fields.professional;
    let contact = &document.fields.contact;
    if !optional_contains(
        personal.relationship_category.as_deref(),
        filters.relationship_category.as_deref(),
    ) || !optional_contains(
        professional.occupation.as_deref(),
        filters.occupation.as_deref(),
    ) || !optional_contains(
        professional.organization.as_deref(),
        filters.organization.as_deref(),
    ) || !optional_contains(contact.current_city.as_deref(), filters.city.as_deref())
    {
        return false;
    }
    if filters
        .favorite
        .is_some_and(|favorite| favorite != personal.favorite)
        || filters
            .has_photo
            .is_some_and(|has_photo| has_photo != document.fields.basic.photo.is_some())
        || filters.tags.iter().any(|tag| {
            !personal
                .tags
                .iter()
                .any(|profile_tag| profile_tag.eq_ignore_ascii_case(tag))
        })
        || !date_matches(
            &document.created_at,
            filters.created_after.as_deref(),
            filters.created_before.as_deref(),
        )
        || !date_matches(
            &document.modified_at,
            filters.modified_after.as_deref(),
            filters.modified_before.as_deref(),
        )
    {
        return false;
    }
    true
}

pub fn encode_cursor(
    secret: &[u8],
    owner_id: &str,
    session_digest: &str,
    criteria: &ProfileSearchCriteria,
    cursor: &SearchCursor,
) -> Result<String, SearchCursorError> {
    let mut envelope = CursorEnvelope {
        after_id: cursor.after_id.clone(),
        scanned_count: cursor.scanned_count,
        scanned_bytes: cursor.scanned_bytes,
        mac: String::new(),
    };
    envelope.mac = cursor_mac(secret, owner_id, session_digest, criteria, &envelope)?;
    serde_json::to_vec(&envelope)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| SearchCursorError::Invalid)
}

pub fn decode_cursor(
    secret: &[u8],
    owner_id: &str,
    session_digest: &str,
    criteria: &ProfileSearchCriteria,
    encoded: &str,
) -> Result<SearchCursor, SearchCursorError> {
    if encoded.is_empty() || encoded.len() > 512 {
        return Err(SearchCursorError::Invalid);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| SearchCursorError::Invalid)?;
    let envelope: CursorEnvelope =
        serde_json::from_slice(&bytes).map_err(|_| SearchCursorError::Invalid)?;
    let id = Uuid::parse_str(&envelope.after_id).map_err(|_| SearchCursorError::Invalid)?;
    if id.to_string() != envelope.after_id
        || envelope.scanned_count == 0
        || envelope.scanned_count > MAX_PROFILE_SEARCH_SCAN
        || envelope.scanned_bytes > MAX_PROFILE_SEARCH_PLAINTEXT_BYTES
    {
        return Err(SearchCursorError::Invalid);
    }
    let actual = hex::decode(envelope.mac.as_bytes()).map_err(|_| SearchCursorError::Invalid)?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| SearchCursorError::Invalid)?;
    mac.update(b"PERSONA-Vault:profile-search-cursor:v1\0");
    mac.update(owner_id.as_bytes());
    mac.update(session_digest.as_bytes());
    mac.update(
        serde_json::to_vec(criteria)
            .map_err(|_| SearchCursorError::Invalid)?
            .as_slice(),
    );
    mac.update(envelope.after_id.as_bytes());
    mac.update(&envelope.scanned_count.to_be_bytes());
    mac.update(&envelope.scanned_bytes.to_be_bytes());
    mac.verify_slice(&actual)
        .map_err(|_| SearchCursorError::Invalid)?;
    Ok(SearchCursor {
        after_id: envelope.after_id,
        scanned_count: envelope.scanned_count,
        scanned_bytes: envelope.scanned_bytes,
    })
}

fn cursor_mac(
    secret: &[u8],
    owner_id: &str,
    session_digest: &str,
    criteria: &ProfileSearchCriteria,
    envelope: &CursorEnvelope,
) -> Result<String, SearchCursorError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| SearchCursorError::Invalid)?;
    mac.update(b"PERSONA-Vault:profile-search-cursor:v1\0");
    mac.update(owner_id.as_bytes());
    mac.update(session_digest.as_bytes());
    mac.update(
        serde_json::to_vec(criteria)
            .map_err(|_| SearchCursorError::Invalid)?
            .as_slice(),
    );
    mac.update(envelope.after_id.as_bytes());
    mac.update(&envelope.scanned_count.to_be_bytes());
    mac.update(&envelope.scanned_bytes.to_be_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn normalize_optional(
    value: &mut Option<String>,
    max_chars: usize,
) -> Result<(), SearchValidationError> {
    let Some(text) = value.as_mut() else {
        return Ok(());
    };
    *text = text.trim().to_owned();
    validate_text(text, max_chars)?;
    if text.is_empty() {
        *value = None;
    } else {
        *text = text.to_lowercase();
    }
    Ok(())
}

fn validate_text(value: &str, max_chars: usize) -> Result<(), SearchValidationError> {
    if value.chars().count() > max_chars {
        return Err(SearchValidationError::TooLarge);
    }
    if value.chars().any(char::is_control) {
        return Err(SearchValidationError::Invalid);
    }
    Ok(())
}

fn normalize_date_filter(value: &mut Option<String>) -> Result<(), SearchValidationError> {
    normalize_optional(value, 10)?;
    if value.as_ref().is_some_and(|date| !is_valid_iso_date(date)) {
        return Err(SearchValidationError::Invalid);
    }
    Ok(())
}

fn optional_contains(value: Option<&str>, filter: Option<&str>) -> bool {
    filter.is_none_or(|filter| value.is_some_and(|value| value.to_lowercase().contains(filter)))
}

fn date_matches(value: &str, after: Option<&str>, before: Option<&str>) -> bool {
    let Some(date) = value.get(..10) else {
        return false;
    };
    after.is_none_or(|after| date >= after) && before.is_none_or(|before| date <= before)
}

fn searchable_values(document: &ProfileDocument) -> Vec<&str> {
    let fields = &document.fields;
    let mut values = Vec::with_capacity(32);
    values.push(fields.basic.full_name.as_str());
    add_optional(&mut values, fields.basic.preferred_name.as_deref());
    add_optional(&mut values, fields.basic.date_of_birth.as_deref());
    add_optional(&mut values, fields.basic.birthplace.as_deref());
    add_optional(&mut values, fields.basic.pronouns.as_deref());
    add_optional(&mut values, fields.basic.nationality.as_deref());
    for phone in &fields.contact.phone_numbers {
        values.push(phone);
    }
    for email in &fields.contact.email_addresses {
        values.push(email);
    }
    add_optional(&mut values, fields.contact.current_city.as_deref());
    add_optional(&mut values, fields.contact.address.as_deref());
    add_optional(&mut values, fields.contact.country.as_deref());
    add_optional(&mut values, fields.contact.personal_website.as_deref());
    add_optional(&mut values, fields.professional.occupation.as_deref());
    add_optional(&mut values, fields.professional.organization.as_deref());
    add_optional(&mut values, fields.professional.job_title.as_deref());
    add_optional(
        &mut values,
        fields.professional.educational_institution.as_deref(),
    );
    add_optional(&mut values, fields.professional.education.as_deref());
    values.extend(fields.professional.skills.iter().map(String::as_str));
    values.extend(
        fields
            .professional
            .professional_interests
            .iter()
            .map(String::as_str),
    );
    add_optional(&mut values, fields.social.linkedin.as_deref());
    add_optional(&mut values, fields.social.github.as_deref());
    add_optional(&mut values, fields.social.instagram.as_deref());
    add_optional(&mut values, fields.social.facebook.as_deref());
    for link in &fields.social.other {
        values.push(&link.label);
        values.push(&link.url);
    }
    add_optional(
        &mut values,
        fields.personal.relationship_category.as_deref(),
    );
    values.extend(fields.personal.interests.iter().map(String::as_str));
    values.extend(fields.personal.hobbies.iter().map(String::as_str));
    for date in &fields.personal.important_dates {
        values.push(&date.label);
        values.push(&date.date);
    }
    values.extend(fields.personal.tags.iter().map(String::as_str));
    add_optional(&mut values, fields.personal.notes.as_deref());
    values
}

fn add_optional<'a>(values: &mut Vec<&'a str>, value: Option<&'a str>) {
    if let Some(value) = value {
        values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::profile_model::{ProfileDocument, ProfileInput, validate_input};

    fn document() -> ProfileDocument {
        let mut input = ProfileInput::default();
        input.basic.full_name = "Zoë Fictional".to_owned();
        input.professional.occupation = Some("Senior Designer".to_owned());
        input.contact.current_city = Some("Māori Bay".to_owned());
        input.personal.relationship_category = Some("Friend".to_owned());
        input.personal.tags = vec!["Design".to_owned(), "Friend".to_owned()];
        let (fields, _) = validate_input(input).unwrap();
        ProfileDocument {
            profile_id: Uuid::new_v4().to_string(),
            owner_account_id: "synthetic-owner".to_owned(),
            schema_version: 1,
            crypto_version: 1,
            created_at: "2025-01-02T03:04:05.000Z".to_owned(),
            modified_at: "2025-02-03T04:05:06.000Z".to_owned(),
            revision: Uuid::new_v4(),
            fields,
        }
    }

    #[test]
    fn unicode_search_is_case_insensitive_across_supported_fields() {
        let document = document();
        let request = ProfileSearchRequest {
            query: Some("MĀORI".to_owned()),
            ..ProfileSearchRequest::default()
        };
        let (criteria, _) = normalize_request(request).unwrap();
        assert!(matches(&document, &criteria));
    }

    #[test]
    fn combined_filters_require_every_selected_tag_and_match_dates() {
        let document = document();
        let request = ProfileSearchRequest {
            filters: ProfileSearchFilters {
                relationship_category: Some("friend".to_owned()),
                favorite: Some(false),
                tags: vec!["design".to_owned(), "FRIEND".to_owned()],
                occupation: Some("designer".to_owned()),
                organization: None,
                city: Some("bay".to_owned()),
                has_photo: Some(false),
                created_after: Some("2025-01-01".to_owned()),
                created_before: Some("2025-01-31".to_owned()),
                modified_after: Some("2025-02-01".to_owned()),
                modified_before: Some("2025-02-28".to_owned()),
            },
            ..ProfileSearchRequest::default()
        };
        let (criteria, _) = normalize_request(request).unwrap();
        assert!(matches(&document, &criteria));
    }

    #[test]
    fn malformed_and_oversized_search_inputs_are_rejected() {
        assert_eq!(
            normalize_request(ProfileSearchRequest {
                query: Some("x".repeat(MAX_PROFILE_SEARCH_QUERY_CHARS + 1)),
                ..ProfileSearchRequest::default()
            }),
            Err(SearchValidationError::TooLarge)
        );
        assert_eq!(
            normalize_request(ProfileSearchRequest {
                sort: "unordered".to_owned(),
                ..ProfileSearchRequest::default()
            }),
            Err(SearchValidationError::Invalid)
        );
        assert_eq!(
            normalize_request(ProfileSearchRequest {
                filters: ProfileSearchFilters {
                    created_after: Some("2025-02-31".to_owned()),
                    ..ProfileSearchFilters::default()
                },
                ..ProfileSearchRequest::default()
            }),
            Err(SearchValidationError::Invalid)
        );
    }

    #[test]
    fn continuation_cursors_bind_owner_session_and_criteria() {
        let secret = [0x5a; 32];
        let (criteria, _) = normalize_request(ProfileSearchRequest::default()).unwrap();
        let cursor = SearchCursor {
            after_id: Uuid::new_v4().to_string(),
            scanned_count: 50,
            scanned_bytes: 4096,
        };
        let token = encode_cursor(&secret, "owner-a", "session-a", &criteria, &cursor).unwrap();
        assert_eq!(
            decode_cursor(&secret, "owner-a", "session-a", &criteria, &token).unwrap(),
            cursor
        );
        assert!(decode_cursor(&secret, "owner-b", "session-a", &criteria, &token).is_err());
        assert!(decode_cursor(&secret, "owner-a", "session-b", &criteria, &token).is_err());
        let changed_criteria = ProfileSearchCriteria {
            query: Some("private".to_owned()),
            ..criteria
        };
        assert!(decode_cursor(&secret, "owner-a", "session-a", &changed_criteria, &token).is_err());
    }
}
