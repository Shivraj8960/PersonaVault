use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

pub const PROFILE_SCHEMA_VERSION: u8 = 1;
pub const MAX_PROFILE_ITEMS_PER_LIST: usize = 30;
pub const MAX_PROFILE_SOCIAL_LINKS: usize = 10;
pub const MAX_PROFILE_PHONE_NUMBERS: usize = 10;
pub const MAX_PROFILE_EMAIL_ADDRESSES: usize = 10;
pub const MAX_PROFILE_TAGS: usize = 30;
pub const MAX_PROFILE_NOTES_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileInput {
    pub basic: BasicInfoInput,
    pub contact: ContactInfoInput,
    pub professional: ProfessionalInfoInput,
    pub social: SocialInfoInput,
    pub personal: PersonalInfoInput,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct BasicInfoInput {
    pub full_name: String,
    pub preferred_name: Option<String>,
    pub photo: Option<ProfilePhotoInput>,
    pub date_of_birth: Option<String>,
    pub birthplace: Option<String>,
    pub pronouns: Option<String>,
    pub nationality: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePhotoInput {
    pub data_base64: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ContactInfoInput {
    pub phone_numbers: Vec<String>,
    pub email_addresses: Vec<String>,
    pub current_city: Option<String>,
    pub address: Option<String>,
    pub country: Option<String>,
    pub personal_website: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ProfessionalInfoInput {
    pub occupation: Option<String>,
    pub organization: Option<String>,
    pub job_title: Option<String>,
    pub educational_institution: Option<String>,
    pub education: Option<String>,
    pub skills: Vec<String>,
    pub professional_interests: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SocialInfoInput {
    pub linkedin: Option<String>,
    pub github: Option<String>,
    pub instagram: Option<String>,
    pub facebook: Option<String>,
    pub other: Vec<SocialLink>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SocialLink {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PersonalInfoInput {
    pub relationship_category: Option<String>,
    pub interests: Vec<String>,
    pub hobbies: Vec<String>,
    pub important_dates: Vec<ImportantDate>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ImportantDate {
    pub label: String,
    pub date: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileFields {
    pub basic: BasicInfo,
    pub contact: ContactInfo,
    pub professional: ProfessionalInfo,
    pub social: SocialInfo,
    pub personal: PersonalInfo,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BasicInfo {
    pub full_name: String,
    pub preferred_name: Option<String>,
    pub photo: Option<ProfilePhoto>,
    pub date_of_birth: Option<String>,
    pub birthplace: Option<String>,
    pub pronouns: Option<String>,
    pub nationality: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfilePhoto {
    pub mime_type: String,
    pub data_base64: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContactInfo {
    pub phone_numbers: Vec<String>,
    pub email_addresses: Vec<String>,
    pub current_city: Option<String>,
    pub address: Option<String>,
    pub country: Option<String>,
    pub personal_website: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfessionalInfo {
    pub occupation: Option<String>,
    pub organization: Option<String>,
    pub job_title: Option<String>,
    pub educational_institution: Option<String>,
    pub education: Option<String>,
    pub skills: Vec<String>,
    pub professional_interests: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SocialInfo {
    pub linkedin: Option<String>,
    pub github: Option<String>,
    pub instagram: Option<String>,
    pub facebook: Option<String>,
    pub other: Vec<SocialLink>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersonalInfo {
    pub relationship_category: Option<String>,
    pub interests: Vec<String>,
    pub hobbies: Vec<String>,
    pub important_dates: Vec<ImportantDate>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileDocument {
    pub profile_id: String,
    pub owner_account_id: String,
    pub schema_version: u8,
    pub crypto_version: u8,
    pub created_at: String,
    pub modified_at: String,
    pub revision: Uuid,
    #[serde(flatten)]
    pub fields: ProfileFields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileValidationError {
    Invalid,
    TooLarge,
}

pub fn validate_input(
    mut input: ProfileInput,
) -> Result<(ProfileFields, Option<ProfilePhotoInput>), ProfileValidationError> {
    trim_required(&mut input.basic.full_name, 160)?;
    if input.basic.full_name.is_empty() {
        return Err(ProfileValidationError::Invalid);
    }
    trim_optional(&mut input.basic.preferred_name, 100)?;
    trim_optional(&mut input.basic.birthplace, 128)?;
    trim_optional(&mut input.basic.pronouns, 64)?;
    trim_optional(&mut input.basic.nationality, 80)?;
    if let Some(date) = input.basic.date_of_birth.as_mut() {
        normalize_date(date, false)?;
    }

    normalize_list(
        &mut input.contact.phone_numbers,
        MAX_PROFILE_PHONE_NUMBERS,
        40,
    )?;
    for phone in &input.contact.phone_numbers {
        if !valid_phone(phone) {
            return Err(ProfileValidationError::Invalid);
        }
    }
    normalize_list(
        &mut input.contact.email_addresses,
        MAX_PROFILE_EMAIL_ADDRESSES,
        254,
    )?;
    if input
        .contact
        .email_addresses
        .iter()
        .any(|email| !valid_email(email))
    {
        return Err(ProfileValidationError::Invalid);
    }
    trim_optional(&mut input.contact.current_city, 128)?;
    trim_optional(&mut input.contact.address, 512)?;
    trim_optional(&mut input.contact.country, 80)?;
    validate_optional_url(&mut input.contact.personal_website)?;

    trim_optional(&mut input.professional.occupation, 160)?;
    trim_optional(&mut input.professional.organization, 160)?;
    trim_optional(&mut input.professional.job_title, 160)?;
    trim_optional(&mut input.professional.educational_institution, 200)?;
    trim_optional(&mut input.professional.education, 1000)?;
    normalize_list(
        &mut input.professional.skills,
        MAX_PROFILE_ITEMS_PER_LIST,
        80,
    )?;
    normalize_list(
        &mut input.professional.professional_interests,
        MAX_PROFILE_ITEMS_PER_LIST,
        120,
    )?;

    validate_optional_url(&mut input.social.linkedin)?;
    validate_optional_url(&mut input.social.github)?;
    validate_optional_url(&mut input.social.instagram)?;
    validate_optional_url(&mut input.social.facebook)?;
    let named_social_count = [
        input.social.linkedin.as_ref(),
        input.social.github.as_ref(),
        input.social.instagram.as_ref(),
        input.social.facebook.as_ref(),
    ]
    .into_iter()
    .flatten()
    .count();
    if input.social.other.len() + named_social_count > MAX_PROFILE_SOCIAL_LINKS {
        return Err(ProfileValidationError::Invalid);
    }
    for link in &mut input.social.other {
        trim_required(&mut link.label, 80)?;
        validate_url(&mut link.url)?;
    }

    trim_optional(&mut input.personal.relationship_category, 64)?;
    normalize_list(
        &mut input.personal.interests,
        MAX_PROFILE_ITEMS_PER_LIST,
        120,
    )?;
    normalize_list(&mut input.personal.hobbies, MAX_PROFILE_ITEMS_PER_LIST, 120)?;
    if input.personal.important_dates.len() > MAX_PROFILE_ITEMS_PER_LIST {
        return Err(ProfileValidationError::Invalid);
    }
    for date in &mut input.personal.important_dates {
        trim_required(&mut date.label, 120)?;
        normalize_date(&mut date.date, true)?;
    }
    normalize_list(&mut input.personal.tags, MAX_PROFILE_TAGS, 48)?;
    trim_optional_bytes(&mut input.personal.notes, MAX_PROFILE_NOTES_BYTES, true)?;

    let photo = input.basic.photo.take();
    Ok((
        ProfileFields {
            basic: BasicInfo {
                full_name: input.basic.full_name,
                preferred_name: input.basic.preferred_name,
                photo: None,
                date_of_birth: input.basic.date_of_birth,
                birthplace: input.basic.birthplace,
                pronouns: input.basic.pronouns,
                nationality: input.basic.nationality,
            },
            contact: ContactInfo {
                phone_numbers: input.contact.phone_numbers,
                email_addresses: input.contact.email_addresses,
                current_city: input.contact.current_city,
                address: input.contact.address,
                country: input.contact.country,
                personal_website: input.contact.personal_website,
            },
            professional: ProfessionalInfo {
                occupation: input.professional.occupation,
                organization: input.professional.organization,
                job_title: input.professional.job_title,
                educational_institution: input.professional.educational_institution,
                education: input.professional.education,
                skills: input.professional.skills,
                professional_interests: input.professional.professional_interests,
            },
            social: SocialInfo {
                linkedin: input.social.linkedin,
                github: input.social.github,
                instagram: input.social.instagram,
                facebook: input.social.facebook,
                other: input.social.other,
            },
            personal: PersonalInfo {
                relationship_category: input.personal.relationship_category,
                interests: input.personal.interests,
                hobbies: input.personal.hobbies,
                important_dates: input.personal.important_dates,
                tags: input.personal.tags,
                favorite: input.personal.favorite,
                notes: input.personal.notes,
            },
        },
        photo,
    ))
}

pub fn validate_stored_fields(fields: &ProfileFields) -> Result<(), ProfileValidationError> {
    let input = ProfileInput {
        basic: BasicInfoInput {
            full_name: fields.basic.full_name.clone(),
            preferred_name: fields.basic.preferred_name.clone(),
            photo: None,
            date_of_birth: fields.basic.date_of_birth.clone(),
            birthplace: fields.basic.birthplace.clone(),
            pronouns: fields.basic.pronouns.clone(),
            nationality: fields.basic.nationality.clone(),
        },
        contact: ContactInfoInput {
            phone_numbers: fields.contact.phone_numbers.clone(),
            email_addresses: fields.contact.email_addresses.clone(),
            current_city: fields.contact.current_city.clone(),
            address: fields.contact.address.clone(),
            country: fields.contact.country.clone(),
            personal_website: fields.contact.personal_website.clone(),
        },
        professional: ProfessionalInfoInput {
            occupation: fields.professional.occupation.clone(),
            organization: fields.professional.organization.clone(),
            job_title: fields.professional.job_title.clone(),
            educational_institution: fields.professional.educational_institution.clone(),
            education: fields.professional.education.clone(),
            skills: fields.professional.skills.clone(),
            professional_interests: fields.professional.professional_interests.clone(),
        },
        social: SocialInfoInput {
            linkedin: fields.social.linkedin.clone(),
            github: fields.social.github.clone(),
            instagram: fields.social.instagram.clone(),
            facebook: fields.social.facebook.clone(),
            other: fields.social.other.clone(),
        },
        personal: PersonalInfoInput {
            relationship_category: fields.personal.relationship_category.clone(),
            interests: fields.personal.interests.clone(),
            hobbies: fields.personal.hobbies.clone(),
            important_dates: fields.personal.important_dates.clone(),
            tags: fields.personal.tags.clone(),
            favorite: fields.personal.favorite,
            notes: fields.personal.notes.clone(),
        },
    };
    let (mut normalized, _) = validate_input(input)?;
    normalized.basic.photo = fields.basic.photo.clone();
    if &normalized != fields {
        return Err(ProfileValidationError::Invalid);
    }
    if let Some(photo) = &fields.basic.photo {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if photo.mime_type != "image/jpeg"
            || photo.data_base64.is_empty()
            || photo.data_base64.len() > 4 * 96 * 1024 / 3 + 8
        {
            return Err(ProfileValidationError::Invalid);
        }
        let bytes = STANDARD
            .decode(photo.data_base64.as_bytes())
            .map_err(|_| ProfileValidationError::Invalid)?;
        if bytes.len() > 96 * 1024 || !bytes.starts_with(&[0xff, 0xd8]) {
            return Err(ProfileValidationError::Invalid);
        }
    }
    Ok(())
}

fn normalize_list(
    values: &mut Vec<String>,
    max_items: usize,
    max_chars: usize,
) -> Result<(), ProfileValidationError> {
    if values.len() > max_items {
        return Err(ProfileValidationError::Invalid);
    }
    for value in values.iter_mut() {
        *value = value.trim().to_owned();
        check_text(value, max_chars, false)?;
        if value.is_empty() {
            return Err(ProfileValidationError::Invalid);
        }
    }
    Ok(())
}

fn trim_required(value: &mut String, max_chars: usize) -> Result<(), ProfileValidationError> {
    *value = value.trim().to_owned();
    check_text(value, max_chars, false)
}

fn trim_optional(
    value: &mut Option<String>,
    max_chars: usize,
) -> Result<(), ProfileValidationError> {
    if let Some(text) = value.as_mut() {
        *text = text.trim().to_owned();
        check_text(text, max_chars, false)?;
        if text.is_empty() {
            *value = None;
        }
    }
    Ok(())
}

fn trim_optional_bytes(
    value: &mut Option<String>,
    max_bytes: usize,
    multiline: bool,
) -> Result<(), ProfileValidationError> {
    if let Some(text) = value.as_mut() {
        *text = text.trim().to_owned();
        if text.len() > max_bytes {
            return Err(ProfileValidationError::TooLarge);
        }
        check_text(text, max_bytes, multiline)?;
        if text.is_empty() {
            *value = None;
        }
    }
    Ok(())
}

fn check_text(
    value: &str,
    max_chars: usize,
    multiline: bool,
) -> Result<(), ProfileValidationError> {
    if value.chars().count() > max_chars
        || value.chars().any(|character| {
            character.is_control() && !(multiline && matches!(character, '\n' | '\r' | '\t'))
        })
    {
        return Err(ProfileValidationError::Invalid);
    }
    Ok(())
}

fn validate_optional_url(value: &mut Option<String>) -> Result<(), ProfileValidationError> {
    trim_optional(value, 2048)?;
    if let Some(url) = value {
        validate_url(url)?;
    }
    Ok(())
}

fn validate_url(value: &str) -> Result<(), ProfileValidationError> {
    if value.len() > 2048 || value.chars().any(char::is_control) {
        return Err(ProfileValidationError::Invalid);
    }
    let parsed = Url::parse(value).map_err(|_| ProfileValidationError::Invalid)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(ProfileValidationError::Invalid);
    }
    Ok(())
}

fn valid_email(value: &str) -> bool {
    if value.len() > 254 || value.chars().any(char::is_whitespace) {
        return false;
    }
    let mut parts = value.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn valid_phone(value: &str) -> bool {
    let mut digits = 0;
    let mut plus_seen = false;
    for (index, character) in value.chars().enumerate() {
        match character {
            '+' if index == 0 && !plus_seen => plus_seen = true,
            '0'..='9' => digits += 1,
            '(' | ')' | '-' | '.' | ' ' => {}
            _ => return false,
        }
    }
    (3..=24).contains(&digits)
}

fn normalize_date(value: &mut String, allow_future: bool) -> Result<(), ProfileValidationError> {
    let Some((year, month, day)) = parse_date(value) else {
        return Err(ProfileValidationError::Invalid);
    };
    if !(1800..=2100).contains(&year) {
        return Err(ProfileValidationError::Invalid);
    }
    if !allow_future && (year, month, day) > current_utc_date() {
        return Err(ProfileValidationError::Invalid);
    }
    Ok(())
}

fn parse_date(value: &str) -> Option<(i32, u32, u32)> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year = value[..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=days).contains(&day).then_some((year, month, day))
}

pub fn is_valid_iso_date(value: &str) -> bool {
    parse_date(value).is_some_and(|(year, _, _)| (1800..=2100).contains(&year))
}

fn current_utc_date() -> (i32, u32, u32) {
    let days_since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86_400;
    let z = days_since_epoch as i64 + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn input(name: &str) -> ProfileInput {
        serde_json::from_value(json!({
            "basic": {"full_name": name},
            "contact": {},
            "professional": {},
            "social": {},
            "personal": {}
        }))
        .unwrap()
    }

    #[test]
    fn unicode_names_and_optional_sections_are_valid() {
        let (fields, photo) = validate_input(input("山田 太郎")).unwrap();
        assert_eq!(fields.basic.full_name, "山田 太郎");
        assert!(fields.basic.photo.is_none());
        assert!(fields.contact.email_addresses.is_empty());
        assert!(photo.is_none());
    }

    #[test]
    fn date_validation_rejects_invalid_and_future_birth_dates() {
        let mut invalid = input("Synthetic Person");
        invalid.basic.date_of_birth = Some("2023-02-29".into());
        assert_eq!(
            validate_input(invalid).unwrap_err(),
            ProfileValidationError::Invalid
        );

        let mut future = input("Synthetic Person");
        future.basic.date_of_birth = Some("2100-01-01".into());
        assert_eq!(
            validate_input(future).unwrap_err(),
            ProfileValidationError::Invalid
        );
    }

    #[test]
    fn unsafe_social_urls_and_unbounded_lists_are_rejected() {
        let mut unsafe_link = input("Synthetic Person");
        unsafe_link.social.github = Some("javascript:alert(1)".into());
        assert_eq!(
            validate_input(unsafe_link).unwrap_err(),
            ProfileValidationError::Invalid
        );

        let mut too_many = input("Synthetic Person");
        too_many.contact.email_addresses =
            vec!["p@example.test".into(); MAX_PROFILE_EMAIL_ADDRESSES + 1];
        assert_eq!(
            validate_input(too_many).unwrap_err(),
            ProfileValidationError::Invalid
        );
    }

    #[test]
    fn notes_and_required_display_name_have_strict_bounds() {
        let mut empty = input("   ");
        assert_eq!(
            validate_input(empty).unwrap_err(),
            ProfileValidationError::Invalid
        );
        empty = input("Synthetic Person");
        empty.personal.notes = Some("x".repeat(MAX_PROFILE_NOTES_BYTES + 1));
        assert_eq!(
            validate_input(empty).unwrap_err(),
            ProfileValidationError::TooLarge
        );
    }
}
