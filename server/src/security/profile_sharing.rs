use crate::security::{
    encryption::{self, EncryptionError, KEY_LEN, NONCE_LEN},
    profile_model::{
        ContactInfo, ImportantDate, ProfessionalInfo, ProfileDocument, ProfilePhoto, SocialInfo,
    },
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256, setup_receiver, setup_sender,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SHARE_SNAPSHOT_CRYPTO_VERSION: u8 = 1;
pub const MAX_SHARE_SNAPSHOT_PLAINTEXT_BYTES: usize = 1024 * 1024;
const AEAD_TAG_BYTES: usize = 16;
const PRIVATE_KEY_MAGIC: &[u8; 4] = b"PVAK";
const PRIVATE_KEY_ENVELOPE_VERSION: u8 = 1;
const PRIVATE_KEY_ENVELOPE_LEN: usize = 4 + 1 + NONCE_LEN + KEY_LEN + AEAD_TAG_BYTES;
const HPKE_KEY_MAGIC: &[u8; 4] = b"PVHW";
const HPKE_KEY_ENVELOPE_VERSION: u8 = 1;
const HPKE_ENCAPSULATED_KEY_LEN: usize = 32;
const HPKE_KEY_CIPHERTEXT_LEN: usize = KEY_LEN + AEAD_TAG_BYTES;
const HPKE_KEY_ENVELOPE_LEN: usize = 4 + 1 + HPKE_ENCAPSULATED_KEY_LEN + HPKE_KEY_CIPHERTEXT_LEN;

type SharingKem = X25519HkdfSha256;
type SharingHpkeAead = ChaCha20Poly1305;
type SharingHpkeKdf = HkdfSha256;
pub type RecipientPrivateKey = <SharingKem as Kem>::PrivateKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SharedFieldSelection {
    pub basic: bool,
    pub photo: bool,
    pub contact: bool,
    pub professional: bool,
    pub social_links: bool,
    pub interests: bool,
    pub relationship_information: bool,
    pub tags: bool,
    pub personal_notes: bool,
}

impl SharedFieldSelection {
    pub fn is_empty(self) -> bool {
        !(self.basic
            || self.photo
            || self.contact
            || self.professional
            || self.social_links
            || self.interests
            || self.relationship_information
            || self.tags
            || self.personal_notes)
    }

    pub fn to_mask(self) -> Result<i64, ProfileSharingError> {
        if self.is_empty() {
            return Err(ProfileSharingError::EmptySelection);
        }
        let fields = [
            self.basic,
            self.photo,
            self.contact,
            self.professional,
            self.social_links,
            self.interests,
            self.relationship_information,
            self.tags,
            self.personal_notes,
        ];
        Ok(fields
            .into_iter()
            .enumerate()
            .fold(0i64, |mask, (bit, selected)| {
                mask | (i64::from(selected) << bit)
            }))
    }

    pub fn from_mask(mask: i64) -> Result<Self, ProfileSharingError> {
        if !(1..=511).contains(&mask) {
            return Err(ProfileSharingError::InvalidEnvelope);
        }
        Ok(Self {
            basic: mask & (1 << 0) != 0,
            photo: mask & (1 << 1) != 0,
            contact: mask & (1 << 2) != 0,
            professional: mask & (1 << 3) != 0,
            social_links: mask & (1 << 4) != 0,
            interests: mask & (1 << 5) != 0,
            relationship_information: mask & (1 << 6) != 0,
            tags: mask & (1 << 7) != 0,
            personal_notes: mask & (1 << 8) != 0,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareBinding {
    pub share_id: Uuid,
    pub owner_account_id: Uuid,
    pub recipient_account_id: Uuid,
    pub source_profile_id: Uuid,
    pub snapshot_revision: Uuid,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedProfileFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic: Option<SharedBasicInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub photo: Option<ProfilePhoto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact: Option<ContactInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub professional: Option<ProfessionalInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub social_links: Option<SocialInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interests: Option<SharedInterests>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship_information: Option<SharedRelationshipInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal_notes: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedBasicInfo {
    pub full_name: String,
    pub preferred_name: Option<String>,
    pub date_of_birth: Option<String>,
    pub birthplace: Option<String>,
    pub pronouns: Option<String>,
    pub nationality: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedInterests {
    pub interests: Vec<String>,
    pub hobbies: Vec<String>,
    pub important_dates: Vec<ImportantDate>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedRelationshipInformation {
    pub relationship_category: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharedProfileSnapshot {
    pub share_id: Uuid,
    pub owner_account_id: Uuid,
    pub recipient_account_id: Uuid,
    pub source_profile_id: Uuid,
    pub schema_version: u8,
    pub crypto_version: u8,
    pub snapshot_revision: Uuid,
    pub published_at: String,
    pub fields: SharedProfileFields,
}

#[derive(Debug, PartialEq, Eq)]
pub struct EncryptedShareSnapshot {
    pub crypto_version: u8,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecipientKeyMaterial {
    pub public_key: Vec<u8>,
    pub private_key_envelope: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileSharingError {
    InvalidContext,
    EmptySelection,
    InvalidKeyLength,
    InvalidEnvelope,
    UnsupportedVersion,
    PlaintextTooLarge,
    EncryptionFailed,
    AuthenticationFailed,
    KeyOperationFailed,
}

/// Project selected values from an already-authenticated, server-decrypted
/// profile. No client-provided profile values are accepted here. Unselected
/// sections are `None` and are omitted entirely from serialized JSON.
pub fn project_snapshot(
    source: &ProfileDocument,
    binding: ShareBinding,
    published_at: String,
    selection: SharedFieldSelection,
) -> Result<SharedProfileSnapshot, ProfileSharingError> {
    if selection.is_empty() {
        return Err(ProfileSharingError::EmptySelection);
    }

    let owner_id = Uuid::parse_str(&source.owner_account_id)
        .map_err(|_| ProfileSharingError::InvalidContext)?;
    let profile_id =
        Uuid::parse_str(&source.profile_id).map_err(|_| ProfileSharingError::InvalidContext)?;
    if owner_id != binding.owner_account_id || profile_id != binding.source_profile_id {
        return Err(ProfileSharingError::InvalidContext);
    }

    let personal = &source.fields.personal;
    let fields = SharedProfileFields {
        basic: selection.basic.then(|| SharedBasicInfo {
            full_name: source.fields.basic.full_name.clone(),
            preferred_name: source.fields.basic.preferred_name.clone(),
            date_of_birth: source.fields.basic.date_of_birth.clone(),
            birthplace: source.fields.basic.birthplace.clone(),
            pronouns: source.fields.basic.pronouns.clone(),
            nationality: source.fields.basic.nationality.clone(),
        }),
        photo: selection
            .photo
            .then(|| source.fields.basic.photo.clone())
            .flatten(),
        contact: selection.contact.then(|| source.fields.contact.clone()),
        professional: selection
            .professional
            .then(|| source.fields.professional.clone()),
        social_links: selection.social_links.then(|| source.fields.social.clone()),
        interests: selection.interests.then(|| SharedInterests {
            interests: personal.interests.clone(),
            hobbies: personal.hobbies.clone(),
            important_dates: personal.important_dates.clone(),
        }),
        relationship_information: selection.relationship_information.then(|| {
            SharedRelationshipInformation {
                relationship_category: personal.relationship_category.clone(),
            }
        }),
        tags: selection.tags.then(|| personal.tags.clone()),
        personal_notes: selection
            .personal_notes
            .then(|| personal.notes.clone())
            .flatten(),
    };

    Ok(SharedProfileSnapshot {
        share_id: binding.share_id,
        owner_account_id: binding.owner_account_id,
        recipient_account_id: binding.recipient_account_id,
        source_profile_id: binding.source_profile_id,
        schema_version: source.schema_version,
        crypto_version: SHARE_SNAPSHOT_CRYPTO_VERSION,
        snapshot_revision: binding.snapshot_revision,
        published_at,
        fields,
    })
}

/// Generate a fresh independent key for exactly one share snapshot. This key
/// must be HPKE-wrapped for the recipient before it is persisted.
pub fn generate_sharing_key() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(encryption::generate_key())
}

/// Generate an X25519 HPKE recipient keypair and wrap its private key under
/// the account DEK. Only the public key and authenticated envelope leave this
/// function; the HPKE private key type zeroizes its scalar on drop.
pub fn generate_recipient_key_material(
    account_data_key: &[u8],
    account_id: Uuid,
) -> Result<RecipientKeyMaterial, ProfileSharingError> {
    if account_data_key.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidKeyLength);
    }
    let (private_key, public_key) = SharingKem::gen_keypair();
    let mut serialized_private_key = Zeroizing::new(vec![0u8; KEY_LEN]);
    private_key.write_exact(&mut serialized_private_key);
    let public_key = public_key.to_bytes().as_slice().to_vec();
    let private_key_envelope =
        wrap_recipient_private_key(account_data_key, account_id, &serialized_private_key)?;
    Ok(RecipientKeyMaterial {
        public_key,
        private_key_envelope,
    })
}

/// Validate and unwrap one account-bound recipient private-key envelope using
/// the already-unlocked account DEK. The returned HPKE key zeroizes on drop.
pub fn unwrap_recipient_private_key(
    account_data_key: &[u8],
    account_id: Uuid,
    envelope: &[u8],
) -> Result<RecipientPrivateKey, ProfileSharingError> {
    if account_data_key.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidKeyLength);
    }
    if envelope.len() != PRIVATE_KEY_ENVELOPE_LEN || &envelope[..4] != PRIVATE_KEY_MAGIC {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    if envelope[4] != PRIVATE_KEY_ENVELOPE_VERSION {
        return Err(ProfileSharingError::UnsupportedVersion);
    }
    let nonce_start = 4 + 1;
    let ciphertext_start = nonce_start + NONCE_LEN;
    let aad = private_key_aad(account_id);
    let plaintext = Zeroizing::new(
        encryption::decrypt(
            account_data_key,
            &envelope[nonce_start..ciphertext_start],
            &envelope[ciphertext_start..],
            &aad,
        )
        .map_err(map_encryption_error)?,
    );
    if plaintext.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    <SharingKem as Kem>::PrivateKey::from_bytes(&plaintext)
        .map_err(|_| ProfileSharingError::InvalidEnvelope)
}

/// Validate a persisted recipient-key row, unwrap its private key, and ensure
/// the authenticated private/public pair agrees before any share operation.
pub fn unlock_recipient_private_key(
    account_data_key: &[u8],
    account_id: Uuid,
    crypto_version: i64,
    public_key_bytes: &[u8],
    private_key_envelope: &[u8],
) -> Result<RecipientPrivateKey, ProfileSharingError> {
    if crypto_version != i64::from(PRIVATE_KEY_ENVELOPE_VERSION) {
        return Err(ProfileSharingError::UnsupportedVersion);
    }
    let public_key = validate_recipient_public_key(public_key_bytes)?;
    let private_key =
        unwrap_recipient_private_key(account_data_key, account_id, private_key_envelope)?;
    let derived_public_key = <SharingKem as Kem>::sk_to_pk(&private_key);
    if public_key != derived_public_key {
        return Err(ProfileSharingError::AuthenticationFailed);
    }
    Ok(private_key)
}

/// Parse a recipient public key using the fixed HPKE KEM before it is used.
pub fn validate_recipient_public_key(
    public_key: &[u8],
) -> Result<<SharingKem as Kem>::PublicKey, ProfileSharingError> {
    if public_key.len() != HPKE_ENCAPSULATED_KEY_LEN {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    <SharingKem as Kem>::PublicKey::from_bytes(public_key)
        .map_err(|_| ProfileSharingError::InvalidEnvelope)
}

/// HPKE-wrap a per-share random key to one recipient. The fixed suite and
/// context binding are encoded in PVHW v1; callers must also persist the share
/// row and authorization state atomically.
pub fn wrap_sharing_key(
    recipient_public_key: &[u8],
    binding: ShareBinding,
    sharing_key: &[u8],
) -> Result<Vec<u8>, ProfileSharingError> {
    if sharing_key.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidKeyLength);
    }
    let recipient_public_key = validate_recipient_public_key(recipient_public_key)?;
    let info = hpke_info(binding);
    let aad = hpke_aad(binding);
    let (encapsulated_key, mut sender) =
        setup_sender::<SharingHpkeAead, SharingHpkeKdf, SharingKem>(
            &OpModeS::Base,
            &recipient_public_key,
            &info,
        )
        .map_err(|_| ProfileSharingError::KeyOperationFailed)?;
    let ciphertext = sender
        .seal(sharing_key, &aad)
        .map_err(|_| ProfileSharingError::KeyOperationFailed)?;
    if ciphertext.len() != HPKE_KEY_CIPHERTEXT_LEN {
        return Err(ProfileSharingError::InvalidEnvelope);
    }

    let mut envelope = Vec::with_capacity(HPKE_KEY_ENVELOPE_LEN);
    envelope.extend_from_slice(HPKE_KEY_MAGIC);
    envelope.push(HPKE_KEY_ENVELOPE_VERSION);
    envelope.extend_from_slice(encapsulated_key.to_bytes().as_slice());
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Open a PVHW envelope with the intended recipient's unlocked private key.
/// Context mismatch or tampering produces no sharing key.
pub fn unwrap_sharing_key(
    recipient_private_key: &RecipientPrivateKey,
    binding: ShareBinding,
    envelope: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ProfileSharingError> {
    if envelope.len() != HPKE_KEY_ENVELOPE_LEN || &envelope[..4] != HPKE_KEY_MAGIC {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    if envelope[4] != HPKE_KEY_ENVELOPE_VERSION {
        return Err(ProfileSharingError::UnsupportedVersion);
    }
    let encapsulated_start = 4 + 1;
    let ciphertext_start = encapsulated_start + HPKE_ENCAPSULATED_KEY_LEN;
    let encapsulated_key = <SharingKem as Kem>::EncappedKey::from_bytes(
        &envelope[encapsulated_start..ciphertext_start],
    )
    .map_err(|_| ProfileSharingError::InvalidEnvelope)?;
    let info = hpke_info(binding);
    let aad = hpke_aad(binding);
    let mut receiver = setup_receiver::<SharingHpkeAead, SharingHpkeKdf, SharingKem>(
        &OpModeR::Base,
        recipient_private_key,
        &encapsulated_key,
        &info,
    )
    .map_err(|_| ProfileSharingError::AuthenticationFailed)?;
    let plaintext = Zeroizing::new(
        receiver
            .open(&envelope[ciphertext_start..], &aad)
            .map_err(|_| ProfileSharingError::AuthenticationFailed)?,
    );
    if plaintext.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    let mut sharing_key = Zeroizing::new([0u8; KEY_LEN]);
    sharing_key.copy_from_slice(&plaintext);
    Ok(sharing_key)
}

/// Encrypt a projected snapshot with a per-share random key and context-bound
/// AAD. The key must be wrapped for its intended recipient before persistence.
pub fn encrypt_snapshot(
    sharing_key: &[u8],
    binding: ShareBinding,
    plaintext: &[u8],
) -> Result<EncryptedShareSnapshot, ProfileSharingError> {
    if sharing_key.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidKeyLength);
    }
    if plaintext.len() > MAX_SHARE_SNAPSHOT_PLAINTEXT_BYTES {
        return Err(ProfileSharingError::PlaintextTooLarge);
    }
    let aad = snapshot_aad(binding);
    let (nonce, ciphertext) =
        encryption::encrypt(sharing_key, plaintext, &aad).map_err(map_encryption_error)?;
    Ok(EncryptedShareSnapshot {
        crypto_version: SHARE_SNAPSHOT_CRYPTO_VERSION,
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

/// Authenticate/decrypt one snapshot only for the full owner/recipient/share/
/// profile/revision binding tuple. Returned plaintext zeroizes on drop.
pub fn decrypt_snapshot(
    sharing_key: &[u8],
    binding: ShareBinding,
    encrypted: &EncryptedShareSnapshot,
) -> Result<Zeroizing<Vec<u8>>, ProfileSharingError> {
    if sharing_key.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidKeyLength);
    }
    if encrypted.crypto_version != SHARE_SNAPSHOT_CRYPTO_VERSION {
        return Err(ProfileSharingError::UnsupportedVersion);
    }
    if encrypted.nonce.len() != NONCE_LEN
        || encrypted.ciphertext.len() < AEAD_TAG_BYTES
        || encrypted.ciphertext.len() > MAX_SHARE_SNAPSHOT_PLAINTEXT_BYTES + AEAD_TAG_BYTES
    {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    let aad = snapshot_aad(binding);
    let plaintext = encryption::decrypt(sharing_key, &encrypted.nonce, &encrypted.ciphertext, &aad)
        .map_err(map_encryption_error)?;
    Ok(Zeroizing::new(plaintext))
}

fn snapshot_aad(binding: ShareBinding) -> Vec<u8> {
    binding_aad(
        b"PERSONA-Vault:profile-share-snapshot\0",
        SHARE_SNAPSHOT_CRYPTO_VERSION,
        binding,
    )
}

fn hpke_info(binding: ShareBinding) -> Vec<u8> {
    binding_aad(b"PERSONA-Vault:profile-share-hpke-info\0", 1, binding)
}

fn hpke_aad(binding: ShareBinding) -> Vec<u8> {
    binding_aad(b"PERSONA-Vault:profile-share-hpke-aad\0", 1, binding)
}

fn binding_aad(domain: &[u8], version: u8, binding: ShareBinding) -> Vec<u8> {
    let mut aad = domain.to_vec();
    aad.push(version);
    for identifier in [
        binding.share_id,
        binding.owner_account_id,
        binding.recipient_account_id,
        binding.source_profile_id,
        binding.snapshot_revision,
    ] {
        aad.extend_from_slice(&(identifier.as_bytes().len() as u32).to_be_bytes());
        aad.extend_from_slice(identifier.as_bytes());
    }
    aad
}

fn private_key_aad(account_id: Uuid) -> Vec<u8> {
    let mut aad = b"PERSONA-Vault:account-sharing-private-key\0".to_vec();
    aad.push(PRIVATE_KEY_ENVELOPE_VERSION);
    aad.extend_from_slice(&(account_id.as_bytes().len() as u32).to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad
}

fn wrap_recipient_private_key(
    account_data_key: &[u8],
    account_id: Uuid,
    private_key: &[u8],
) -> Result<Vec<u8>, ProfileSharingError> {
    if private_key.len() != KEY_LEN {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    let aad = private_key_aad(account_id);
    let (nonce, ciphertext) =
        encryption::encrypt(account_data_key, private_key, &aad).map_err(map_encryption_error)?;
    if ciphertext.len() != KEY_LEN + AEAD_TAG_BYTES {
        return Err(ProfileSharingError::InvalidEnvelope);
    }
    let mut envelope = Vec::with_capacity(PRIVATE_KEY_ENVELOPE_LEN);
    envelope.extend_from_slice(PRIVATE_KEY_MAGIC);
    envelope.push(PRIVATE_KEY_ENVELOPE_VERSION);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

fn map_encryption_error(error: EncryptionError) -> ProfileSharingError {
    match error {
        EncryptionError::InvalidKeyLength => ProfileSharingError::InvalidKeyLength,
        EncryptionError::InvalidNonceLength | EncryptionError::InvalidEnvelope => {
            ProfileSharingError::InvalidEnvelope
        }
        EncryptionError::UnsupportedVersion => ProfileSharingError::UnsupportedVersion,
        EncryptionError::PlaintextTooLarge => ProfileSharingError::PlaintextTooLarge,
        EncryptionError::AuthenticationFailed => ProfileSharingError::AuthenticationFailed,
        EncryptionError::EncryptionFailed
        | EncryptionError::InvalidDataKeyLength
        | EncryptionError::InvalidPasswordLength
        | EncryptionError::KdfFailed => ProfileSharingError::EncryptionFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::profile_model::{
        BasicInfo, ContactInfo, PersonalInfo, ProfessionalInfo, ProfileFields, SocialInfo,
    };

    const OWNER: Uuid = Uuid::from_u128(0x11111111111141118111111111111111);
    const RECIPIENT: Uuid = Uuid::from_u128(0x22222222222242228222222222222222);
    const PROFILE: Uuid = Uuid::from_u128(0x33333333333343338333333333333333);
    const SHARE: Uuid = Uuid::from_u128(0x44444444444444448444444444444444);
    const REVISION: Uuid = Uuid::from_u128(0x55555555555545558555555555555555);

    fn binding() -> ShareBinding {
        ShareBinding {
            share_id: SHARE,
            owner_account_id: OWNER,
            recipient_account_id: RECIPIENT,
            source_profile_id: PROFILE,
            snapshot_revision: REVISION,
        }
    }

    fn profile() -> ProfileDocument {
        ProfileDocument {
            profile_id: PROFILE.to_string(),
            owner_account_id: OWNER.to_string(),
            schema_version: 1,
            crypto_version: 1,
            created_at: "2026-01-02T03:04:05.000Z".to_owned(),
            modified_at: "2026-01-03T04:05:06.000Z".to_owned(),
            revision: Uuid::from_u128(0x66666666666646668666666666666666),
            fields: ProfileFields {
                basic: BasicInfo {
                    full_name: "Synthetic person".to_owned(),
                    preferred_name: Some("Synthetic display".to_owned()),
                    photo: Some(ProfilePhoto {
                        mime_type: "image/jpeg".to_owned(),
                        data_base64: "SYNTHETIC_PHOTO_MARKER".to_owned(),
                    }),
                    date_of_birth: Some("1980-01-02".to_owned()),
                    birthplace: Some("SYNTHETIC_BIRTHPLACE_MARKER".to_owned()),
                    pronouns: Some("they/them".to_owned()),
                    nationality: Some("SYNTHETIC_NATIONALITY_MARKER".to_owned()),
                },
                contact: ContactInfo {
                    phone_numbers: vec!["SYNTHETIC_PHONE_MARKER".to_owned()],
                    email_addresses: vec!["synthetic@example.invalid".to_owned()],
                    current_city: Some("SYNTHETIC_CITY_MARKER".to_owned()),
                    address: Some("SYNTHETIC_ADDRESS_MARKER".to_owned()),
                    country: Some("Synthetic Country".to_owned()),
                    personal_website: None,
                },
                professional: ProfessionalInfo {
                    occupation: Some("Synthetic Occupation".to_owned()),
                    organization: Some("Synthetic Organization".to_owned()),
                    job_title: None,
                    educational_institution: None,
                    education: None,
                    skills: vec![],
                    professional_interests: vec![],
                },
                social: SocialInfo {
                    linkedin: None,
                    github: None,
                    instagram: None,
                    facebook: None,
                    other: vec![],
                },
                personal: PersonalInfo {
                    relationship_category: Some("Synthetic relationship".to_owned()),
                    interests: vec!["Synthetic interest".to_owned()],
                    hobbies: vec!["Synthetic hobby".to_owned()],
                    important_dates: vec![],
                    tags: vec!["SYNTHETIC_TAG_MARKER".to_owned()],
                    favorite: true,
                    notes: Some("SYNTHETIC_PRIVATE_NOTE_MARKER".to_owned()),
                },
            },
        }
    }

    #[test]
    fn projection_omits_every_unselected_section_and_private_marker() {
        let snapshot = project_snapshot(
            &profile(),
            binding(),
            "2026-12-23T00:00:00.000Z".to_owned(),
            SharedFieldSelection {
                basic: true,
                relationship_information: true,
                ..SharedFieldSelection::default()
            },
        )
        .unwrap();
        let json = serde_json::to_string(&snapshot).unwrap();

        assert!(json.contains("Synthetic person"));
        assert!(json.contains("Synthetic relationship"));
        assert!(!json.contains("photo"));
        assert!(!json.contains("contact"));
        assert!(!json.contains("professional"));
        assert!(!json.contains("social_links"));
        assert!(!json.contains("interests"));
        assert!(!json.contains("tags"));
        assert!(!json.contains("personal_notes"));
        assert!(!json.contains("SYNTHETIC_PHONE_MARKER"));
        assert!(!json.contains("SYNTHETIC_ADDRESS_MARKER"));
        assert!(!json.contains("SYNTHETIC_PHOTO_MARKER"));
        assert!(!json.contains("SYNTHETIC_PRIVATE_NOTE_MARKER"));
        assert!(!json.contains("SYNTHETIC_TAG_MARKER"));
    }

    #[test]
    fn selection_is_explicit_and_empty_selection_is_rejected() {
        assert!(SharedFieldSelection::default().is_empty());
        assert_eq!(
            project_snapshot(
                &profile(),
                binding(),
                "2026-12-23T00:00:00.000Z".to_owned(),
                SharedFieldSelection::default()
            ),
            Err(ProfileSharingError::EmptySelection)
        );
        assert!(
            !SharedFieldSelection {
                photo: true,
                ..SharedFieldSelection::default()
            }
            .is_empty()
        );
    }

    #[test]
    fn disclosure_mask_round_trips_and_rejects_unknown_or_empty_values() {
        let selection = SharedFieldSelection {
            basic: true,
            tags: true,
            personal_notes: true,
            ..SharedFieldSelection::default()
        };
        let mask = selection.to_mask().unwrap();
        assert_eq!(SharedFieldSelection::from_mask(mask), Ok(selection));
        assert_eq!(
            SharedFieldSelection::from_mask(0),
            Err(ProfileSharingError::InvalidEnvelope)
        );
        assert_eq!(
            SharedFieldSelection::from_mask(512),
            Err(ProfileSharingError::InvalidEnvelope)
        );
    }

    #[test]
    fn projection_rejects_a_profile_from_another_owner_or_source_id() {
        let mut source = profile();
        source.owner_account_id = Uuid::from_u128(7).to_string();
        assert_eq!(
            project_snapshot(
                &source,
                binding(),
                "2026-12-23T00:00:00.000Z".to_owned(),
                SharedFieldSelection {
                    basic: true,
                    ..SharedFieldSelection::default()
                }
            ),
            Err(ProfileSharingError::InvalidContext)
        );
    }

    #[test]
    fn selected_photo_and_notes_are_included_only_after_explicit_selection() {
        let snapshot = project_snapshot(
            &profile(),
            binding(),
            "2026-12-23T00:00:00.000Z".to_owned(),
            SharedFieldSelection {
                photo: true,
                personal_notes: true,
                ..SharedFieldSelection::default()
            },
        )
        .unwrap();
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(json.contains("SYNTHETIC_PHOTO_MARKER"));
        assert!(json.contains("SYNTHETIC_PRIVATE_NOTE_MARKER"));
        assert!(!json.contains("SYNTHETIC_PHONE_MARKER"));
        assert!(!json.contains("SYNTHETIC_TAG_MARKER"));
    }

    #[test]
    fn encrypted_snapshot_round_trips_with_an_independent_random_key() {
        let first_key = generate_sharing_key();
        let second_key = generate_sharing_key();
        assert_ne!(&first_key[..], &second_key[..]);

        let plaintext = br#"{"synthetic":"shared snapshot"}"#;
        let encrypted = encrypt_snapshot(&first_key[..], binding(), plaintext).unwrap();
        assert_ne!(encrypted.ciphertext, plaintext);
        assert_eq!(
            &decrypt_snapshot(&first_key[..], binding(), &encrypted).unwrap()[..],
            plaintext
        );
        assert_eq!(
            decrypt_snapshot(&second_key[..], binding(), &encrypted),
            Err(ProfileSharingError::AuthenticationFailed)
        );
    }

    #[test]
    fn encrypted_snapshot_binds_owner_recipient_profile_share_and_revision() {
        let sharing_key = generate_sharing_key();
        let encrypted =
            encrypt_snapshot(&sharing_key[..], binding(), b"synthetic payload").unwrap();
        let changed_bindings = [
            ShareBinding {
                owner_account_id: Uuid::from_u128(7),
                ..binding()
            },
            ShareBinding {
                recipient_account_id: Uuid::from_u128(7),
                ..binding()
            },
            ShareBinding {
                source_profile_id: Uuid::from_u128(7),
                ..binding()
            },
            ShareBinding {
                share_id: Uuid::from_u128(7),
                ..binding()
            },
            ShareBinding {
                snapshot_revision: Uuid::from_u128(7),
                ..binding()
            },
        ];

        for changed in changed_bindings {
            assert_eq!(
                decrypt_snapshot(&sharing_key[..], changed, &encrypted),
                Err(ProfileSharingError::AuthenticationFailed)
            );
        }
    }

    #[test]
    fn ciphertext_tampering_and_cross_share_substitution_fail_closed() {
        let sharing_key = generate_sharing_key();
        let mut encrypted =
            encrypt_snapshot(&sharing_key[..], binding(), b"synthetic payload").unwrap();
        encrypted.ciphertext[0] ^= 1;
        assert_eq!(
            decrypt_snapshot(&sharing_key[..], binding(), &encrypted),
            Err(ProfileSharingError::AuthenticationFailed)
        );

        let another_share = ShareBinding {
            share_id: Uuid::from_u128(9),
            ..binding()
        };
        assert_eq!(
            decrypt_snapshot(&sharing_key[..], another_share, &encrypted),
            Err(ProfileSharingError::AuthenticationFailed)
        );
    }

    #[test]
    fn malformed_versions_nonce_lengths_and_payload_sizes_are_rejected() {
        let sharing_key = generate_sharing_key();
        let mut encrypted =
            encrypt_snapshot(&sharing_key[..], binding(), b"synthetic payload").unwrap();

        encrypted.crypto_version += 1;
        assert_eq!(
            decrypt_snapshot(&sharing_key[..], binding(), &encrypted),
            Err(ProfileSharingError::UnsupportedVersion)
        );
        encrypted.crypto_version = SHARE_SNAPSHOT_CRYPTO_VERSION;
        encrypted.nonce.pop();
        assert_eq!(
            decrypt_snapshot(&sharing_key[..], binding(), &encrypted),
            Err(ProfileSharingError::InvalidEnvelope)
        );
        assert_eq!(
            encrypt_snapshot(
                &sharing_key[..],
                binding(),
                &vec![0; MAX_SHARE_SNAPSHOT_PLAINTEXT_BYTES + 1]
            ),
            Err(ProfileSharingError::PlaintextTooLarge)
        );
        assert_eq!(
            encrypt_snapshot(&[0; 16], binding(), b"synthetic payload"),
            Err(ProfileSharingError::InvalidKeyLength)
        );
    }

    #[test]
    fn recipient_private_key_is_wrapped_by_account_dek_and_account_bound() {
        let account_dek = encryption::generate_key();
        let other_dek = encryption::generate_key();
        let material = generate_recipient_key_material(&account_dek, OWNER).unwrap();
        assert_eq!(material.public_key.len(), HPKE_ENCAPSULATED_KEY_LEN);
        assert_eq!(
            material.private_key_envelope.len(),
            PRIVATE_KEY_ENVELOPE_LEN
        );
        assert_eq!(&material.private_key_envelope[..4], PRIVATE_KEY_MAGIC);

        let private_key =
            unwrap_recipient_private_key(&account_dek, OWNER, &material.private_key_envelope)
                .unwrap();
        let private_key_other =
            unwrap_recipient_private_key(&account_dek, OWNER, &material.private_key_envelope)
                .unwrap();
        let sharing_key = generate_sharing_key();
        let wrapped = wrap_sharing_key(&material.public_key, binding(), &sharing_key[..]).unwrap();
        assert_eq!(
            &unwrap_sharing_key(&private_key, binding(), &wrapped).unwrap()[..],
            &sharing_key[..]
        );
        assert!(matches!(
            unwrap_recipient_private_key(&other_dek, OWNER, &material.private_key_envelope),
            Err(ProfileSharingError::AuthenticationFailed)
        ));
        assert!(matches!(
            unwrap_recipient_private_key(&account_dek, RECIPIENT, &material.private_key_envelope),
            Err(ProfileSharingError::AuthenticationFailed)
        ));
        assert_eq!(
            &unwrap_sharing_key(&private_key_other, binding(), &wrapped).unwrap()[..],
            &sharing_key[..]
        );
    }

    #[test]
    fn hpke_envelope_rejects_other_recipient_share_and_tampering() {
        let owner_dek = encryption::generate_key();
        let recipient_a = generate_recipient_key_material(&owner_dek, RECIPIENT).unwrap();
        let recipient_b = generate_recipient_key_material(&owner_dek, OWNER).unwrap();
        let recipient_a_private =
            unwrap_recipient_private_key(&owner_dek, RECIPIENT, &recipient_a.private_key_envelope)
                .unwrap();
        let recipient_b_private =
            unwrap_recipient_private_key(&owner_dek, OWNER, &recipient_b.private_key_envelope)
                .unwrap();
        let sharing_key = generate_sharing_key();
        let envelope =
            wrap_sharing_key(&recipient_a.public_key, binding(), &sharing_key[..]).unwrap();

        assert_eq!(
            unwrap_sharing_key(&recipient_b_private, binding(), &envelope),
            Err(ProfileSharingError::AuthenticationFailed)
        );
        let different_recipient = ShareBinding {
            recipient_account_id: OWNER,
            ..binding()
        };
        assert_eq!(
            unwrap_sharing_key(&recipient_a_private, different_recipient, &envelope),
            Err(ProfileSharingError::AuthenticationFailed)
        );
        let different_share = ShareBinding {
            share_id: Uuid::from_u128(10),
            ..binding()
        };
        assert_eq!(
            unwrap_sharing_key(&recipient_a_private, different_share, &envelope),
            Err(ProfileSharingError::AuthenticationFailed)
        );
        let mut tampered = envelope;
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            unwrap_sharing_key(&recipient_a_private, binding(), &tampered),
            Err(ProfileSharingError::AuthenticationFailed)
        );
    }

    #[test]
    fn hpke_receiver_matches_rfc_9180_appendix_a2_base_vector() {
        // RFC 9180 Appendix A.2.1, sequence number 0:
        // DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305.
        let recipient_private = <SharingKem as Kem>::PrivateKey::from_bytes(
            &hex::decode("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
                .unwrap(),
        )
        .unwrap();
        let encapsulated_key = <SharingKem as Kem>::EncappedKey::from_bytes(
            &hex::decode("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
                .unwrap(),
        )
        .unwrap();
        let info = hex::decode("4f6465206f6e2061204772656369616e2055726e").unwrap();
        let aad = hex::decode("436f756e742d30").unwrap();
        let expected_plaintext =
            hex::decode("4265617574792069732074727574682c20747275746820626561757479").unwrap();
        let ciphertext = hex::decode(concat!(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db",
            "21993c62ce81883d2dd1b51a28"
        ))
        .unwrap();

        let mut receiver = setup_receiver::<SharingHpkeAead, SharingHpkeKdf, SharingKem>(
            &OpModeR::Base,
            &recipient_private,
            &encapsulated_key,
            &info,
        )
        .unwrap();
        let plaintext = receiver.open(&ciphertext, &aad).unwrap();
        assert_eq!(plaintext, expected_plaintext);
    }

    #[test]
    fn hpke_envelope_format_is_strict() {
        let account_dek = encryption::generate_key();
        let recipient = generate_recipient_key_material(&account_dek, RECIPIENT).unwrap();
        let recipient_private =
            unwrap_recipient_private_key(&account_dek, RECIPIENT, &recipient.private_key_envelope)
                .unwrap();
        let sharing_key = generate_sharing_key();
        let envelope =
            wrap_sharing_key(&recipient.public_key, binding(), &sharing_key[..]).unwrap();

        assert_eq!(envelope.len(), HPKE_KEY_ENVELOPE_LEN);
        assert_eq!(&envelope[..4], HPKE_KEY_MAGIC);
        let mut unsupported = envelope.clone();
        unsupported[4] = 2;
        assert_eq!(
            unwrap_sharing_key(&recipient_private, binding(), &unsupported),
            Err(ProfileSharingError::UnsupportedVersion)
        );
        assert_eq!(
            unwrap_sharing_key(
                &recipient_private,
                binding(),
                &envelope[..envelope.len() - 1]
            ),
            Err(ProfileSharingError::InvalidEnvelope)
        );
        assert_eq!(
            wrap_sharing_key(&recipient.public_key, binding(), &[0; 16]),
            Err(ProfileSharingError::InvalidKeyLength)
        );
        assert_eq!(
            validate_recipient_public_key(&recipient.public_key[..31]),
            Err(ProfileSharingError::InvalidEnvelope)
        );
    }

    #[test]
    fn persisted_recipient_key_pair_must_match_and_have_supported_version() {
        let account_dek = encryption::generate_key();
        let recipient = generate_recipient_key_material(&account_dek, RECIPIENT).unwrap();
        assert!(
            unlock_recipient_private_key(
                &account_dek,
                RECIPIENT,
                1,
                &recipient.public_key,
                &recipient.private_key_envelope,
            )
            .is_ok()
        );
        assert_eq!(
            unlock_recipient_private_key(
                &account_dek,
                RECIPIENT,
                2,
                &recipient.public_key,
                &recipient.private_key_envelope,
            )
            .err(),
            Some(ProfileSharingError::UnsupportedVersion)
        );

        let other = generate_recipient_key_material(&account_dek, RECIPIENT).unwrap();
        assert_eq!(
            unlock_recipient_private_key(
                &account_dek,
                RECIPIENT,
                1,
                &other.public_key,
                &recipient.private_key_envelope,
            )
            .err(),
            Some(ProfileSharingError::AuthenticationFailed)
        );
    }
}
