// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::validation_context::ValidationContext;
impl std::fmt::Display for ValidationContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CmsContentinfoTlv => "CMS ContentInfo TLV",
            Self::CmsContentinfoChildren => "CMS ContentInfo children",
            Self::CmsContentinfoDecode => "CMS ContentInfo decode",
            Self::CmsContentinfoTag => "CMS ContentInfo tag",
            Self::CmsSigneddataOidMissingInSodPayload => {
                "CMS SignedData OID missing in SOD payload"
            }
            Self::CmsSigneddataTlv => "CMS SignedData TLV",
            Self::CmsSigneddataPayloadTag => "CMS SignedData payload tag",
            Self::CmsSigneddataWrapper => "CMS SignedData wrapper",
            Self::CmsContenttypeOid => "CMS contentType OID",
            Self::CmsPayloadExtraction => "CMS payload extraction",
            Self::CmsSignerCertificateDerParse => "CMS signer certificate DER parse",
            Self::CmsSignerPublicKeyExtraction => "CMS signer public key extraction",
            Self::CmsVerify => "CMS verify",
            Self::Dg1MrvaDateOfBirth => "DG1.MRVA.date_of_birth",
            Self::Dg1MrvaDateOfBirthCheckDigit => "DG1.MRVA.date_of_birth_check_digit",
            Self::Dg1MrvaDocumentNumberCheckDigit => "DG1.MRVA.document_number_check_digit",
            Self::Dg1MrvaExpiryDate => "DG1.MRVA.expiry_date",
            Self::Dg1MrvaExpiryDateCheckDigit => "DG1.MRVA.expiry_date_check_digit",
            Self::Dg1MrvaMrz => "DG1.MRVA.mrz",
            Self::Dg1MrvbDateOfBirth => "DG1.MRVB.date_of_birth",
            Self::Dg1MrvbDateOfBirthCheckDigit => "DG1.MRVB.date_of_birth_check_digit",
            Self::Dg1MrvbDocumentNumberCheckDigit => "DG1.MRVB.document_number_check_digit",
            Self::Dg1MrvbExpiryDate => "DG1.MRVB.expiry_date",
            Self::Dg1MrvbExpiryDateCheckDigit => "DG1.MRVB.expiry_date_check_digit",
            Self::Dg1MrvbMrz => "DG1.MRVB.mrz",
            Self::Dg1MrzCharacter => "DG1.MRZ.character",
            Self::Dg1MrzDocumentCode => "DG1.MRZ.document_code",
            Self::Dg1MrzLength => "DG1.MRZ.length",
            Self::Dg1Td1CompositeCheckDigit => "DG1.TD1.composite_check_digit",
            Self::Dg1Td1DateOfBirth => "DG1.TD1.date_of_birth",
            Self::Dg1Td1DateOfBirthCheckDigit => "DG1.TD1.date_of_birth_check_digit",
            Self::Dg1Td1DocumentNumberCheckDigit => "DG1.TD1.document_number_check_digit",
            Self::Dg1Td1ExpiryDate => "DG1.TD1.expiry_date",
            Self::Dg1Td1ExpiryDateCheckDigit => "DG1.TD1.expiry_date_check_digit",
            Self::Dg1Td1ExtendedDocumentNumber => "DG1.TD1.extended_document_number",
            Self::Dg1Td1Mrz => "DG1.TD1.mrz",
            Self::Dg1Td2CompositeCheckDigit => "DG1.TD2.composite_check_digit",
            Self::Dg1Td2DateOfBirth => "DG1.TD2.date_of_birth",
            Self::Dg1Td2DateOfBirthCheckDigit => "DG1.TD2.date_of_birth_check_digit",
            Self::Dg1Td2DocumentNumberCheckDigit => "DG1.TD2.document_number_check_digit",
            Self::Dg1Td2ExpiryDate => "DG1.TD2.expiry_date",
            Self::Dg1Td2ExpiryDateCheckDigit => "DG1.TD2.expiry_date_check_digit",
            Self::Dg1Td2ExtendedDocumentNumber => "DG1.TD2.extended_document_number",
            Self::Dg1Td2Mrz => "DG1.TD2.mrz",
            Self::Dg1Td3CompositeCheckDigit => "DG1.TD3.composite_check_digit",
            Self::Dg1Td3DateOfBirth => "DG1.TD3.date_of_birth",
            Self::Dg1Td3DateOfBirthCheckDigit => "DG1.TD3.date_of_birth_check_digit",
            Self::Dg1Td3DocumentNumberCheckDigit => "DG1.TD3.document_number_check_digit",
            Self::Dg1Td3ExpiryDate => "DG1.TD3.expiry_date",
            Self::Dg1Td3ExpiryDateCheckDigit => "DG1.TD3.expiry_date_check_digit",
            Self::Dg1Td3Mrz => "DG1.TD3.mrz",
            Self::Dg1Td3PersonalNumberCheckDigit => "DG1.TD3.personal_number_check_digit",
            Self::Dg1Element => "DG1.element",
            Self::Dg1Mrz => "DG1.mrz",
            Self::Dg1MrzFormat => "DG1.mrz_format",
            Self::Dg11Address => "DG11.address",
            Self::Dg11CursorAdvance => "DG11.cursor_advance",
            Self::Dg11Field => "DG11.field",
            Self::Dg11FullDateOfBirth => "DG11.full_date_of_birth",
            Self::Dg11IndefiniteLengthNotAllowed => "DG11.indefinite_length_not_allowed",
            Self::Dg11LengthDecode => "DG11.length_decode",
            Self::Dg11LengthOctetsExceedContent => "DG11.length_octets_exceed_content",
            Self::Dg11OtherName => "DG11.other_name",
            Self::Dg11OtherNamesCountLength => "DG11.other_names.count_length",
            Self::Dg11OtherNamesFieldLengthExceedsContent => {
                "DG11.other_names.field_length_exceeds_content"
            }
            Self::Dg11OtherTdNumbers => "DG11.other_td_numbers",
            Self::Dg11Payload => "DG11.payload",
            Self::Dg11PlaceOfBirth => "DG11.place_of_birth",
            Self::Dg11ProofOfCitizenship => "DG11.proof_of_citizenship",
            Self::Dg12CursorAdvance => "DG12.cursor_advance",
            Self::Dg12DateOfIssue => "DG12.date_of_issue",
            Self::Dg12Field => "DG12.field",
            Self::Dg12FrontImage => "DG12.front_image",
            Self::Dg12IndefiniteLengthNotAllowed => "DG12.indefinite_length_not_allowed",
            Self::Dg12LengthDecode => "DG12.length_decode",
            Self::Dg12LengthOctetsExceedContent => "DG12.length_octets_exceed_content",
            Self::Dg12OtherName => "DG12.other_name",
            Self::Dg12OtherNamesCountLength => "DG12.other_names.count_length",
            Self::Dg12OtherNamesFieldLengthExceedsContent => {
                "DG12.other_names.field_length_exceeds_content"
            }
            Self::Dg12Payload => "DG12.payload",
            Self::Dg12RearImage => "DG12.rear_image",
            Self::Dg14ContainsWeak3desBasedSecurityInfoSuite => {
                "DG14 contains weak 3DES-based security info suite"
            }
            Self::Dg14Payload => "DG14.payload",
            Self::Dg14ProtectedSecurityInfosDer => "DG14.protected_security_infos_der",
            Self::Dg15PublicKeyMustBeEcOrRsa => "DG15 public key must be EC or RSA",
            Self::Dg15Payload => "DG15.payload",
            Self::Dg15PublicKeyDer => "DG15.public_key_der",
            Self::Dg2Iso39794NestingDepthExceeded => "DG2 ISO-39794 nesting depth exceeded",
            Self::Dg2BiometricInformationGroup => "DG2.biometric_information_group",
            Self::Dg2BiometricInformationGroupChildren => {
                "DG2.biometric_information_group.children"
            }
            Self::Dg2BiometricPayload => "DG2.biometric_payload",
            Self::Dg2FaceRecordTemplateChildren => "DG2.face_record_template.children",
            Self::Dg2FeaturePointsLength => "DG2.feature_points.length",
            Self::Dg2FieldOffset => "DG2.field.offset",
            Self::Dg2ImagePayload => "DG2.image_payload",
            Self::Dg2Iso197945Header => "DG2.iso19794_5.header",
            Self::Dg2Iso397945Application5 => "DG2.iso39794_5.application_5",
            Self::Dg2Iso397945RepresentationBlocks => "DG2.iso39794_5.representation_blocks",
            Self::Dg2Iso397945VersionBlockChildren => "DG2.iso39794_5.version_block.children",
            Self::Dg2Iso397945VersionBlockInteger => "DG2.iso39794_5.version_block.integer",
            Self::Dg2NrImages => "DG2.nr_images",
            Self::Dg2NumberOfInstances => "DG2.number_of_instances",
            Self::Dg2Payload => "DG2.payload",
            Self::Dg2SbhFormatType => "DG2.sbh.format_type",
            Self::Dg7DisplayedImageCountRaw => "DG7.displayed_image_count_raw",
            Self::Dg7ImageData => "DG7.image_data",
            Self::Dg7Payload => "DG7.payload",
            Self::EcSpkiEncodeFailure => "EC SPKI encode failure",
            Self::EcGroupBuildFailure => "EC group build failure",
            Self::EcKeyGenerationFailure => "EC key generation failure",
            Self::EcKeyWrappingFailure => "EC key wrapping failure",
            Self::RsaSpkiEncodeFailure => "RSA SPKI encode failure",
            Self::RsaKeyGenerationFailure => "RSA key generation failure",
            Self::RsaKeyWrappingFailure => "RSA key wrapping failure",
            Self::SodHashTamperDetection => "SOD.hash_tamper_detection",
            Self::SodRaw => "SOD.raw",
            Self::SodSignedDataContainer => "SOD.signed_data_container",
            Self::SodCmsParse => "SOD/CMS parse",
            Self::SodCmsVerify => "SOD/CMS verify",
            Self::SodX509 => "SOD/X509",
            Self::X509storebuilderAddCert => "X509StoreBuilder::add_cert",
            Self::X509storebuilderNew => "X509StoreBuilder::new",
            Self::CdnBaseUrl => "cdn_base_url",
            Self::ChallengeNonce => "challenge.nonce",
            Self::ChallengeProof => "challenge_proof",
            Self::ChallengeProofChallengeNonce => "challenge_proof.challenge_nonce",
            Self::ChallengeProofChallengeSignature => "challenge_proof.challenge_signature",
            Self::ChallengeProofSignatureAlg => "challenge_proof.signature_alg",
            Self::ChipAuthenticationMacKey => "chip_authentication_mac_key",
            Self::Ciphertext => "ciphertext",
            Self::Claims108 => "claims[108]",
            Self::Claims110 => "claims[110]",
            Self::Claims203 => "claims[203]",
            Self::Claims205 => "claims[205]",
            Self::ClaimsCbor => "claims_cbor",
            Self::ClaimsCborSha256 => "claims_cbor_sha256",
            Self::CredentialType => "credential_type",
            Self::DerivedKey => "derived_key",
            Self::Devicetype => "deviceType",
            Self::Dg2RawBytes => "dg2_raw_bytes",
            Self::ExpectedDg11ParseResult => "expected DG11 parse result",
            Self::ExpectedDg12ParseResult => "expected DG12 parse result",
            Self::ExpectedDg7ParseResult => "expected DG7 parse result",
            Self::Expression => "expression",
            Self::Eyecolor => "eyeColor",
            Self::Faceimagetype => "faceImageType",
            Self::Facialrecorddatalength => "facialRecordDataLength",
            Self::Featuremask => "featureMask",
            Self::Featurepoints => "featurePoints",
            Self::FingerprintCborSha256 => "fingerprint_cbor_sha256",
            Self::Gender => "gender",
            Self::Haircolor => "hairColor",
            Self::IdDateOfBirth => "id_date_of_birth",
            Self::IdDateOfExpiry => "id_date_of_expiry",
            Self::IdDateOfIssue => "id_date_of_issue",
            Self::IdDocumentNumber => "id_document_number",
            Self::IdFamilyName => "id_family_name",
            Self::IdFullName => "id_full_name",
            Self::IdGivenName => "id_given_name",
            Self::IdIssuingState => "id_issuing_state",
            Self::IdNationality => "id_nationality",
            Self::Imagecolorspace => "imageColorSpace",
            Self::Imagedatatype => "imageDataType",
            Self::Imageheight => "imageHeight",
            Self::Imagewidth => "imageWidth",
            Self::InvalidUtf8InOtherComposite => "invalid utf8 in other composite",
            Self::InvalidUtf8InOtherPersonal => "invalid utf8 in other personal",
            Self::InvalidUtf8InTd1Mrz => "invalid utf8 in td1 mrz",
            Self::InvalidUtf8InTd2Composite => "invalid utf8 in td2 composite",
            Self::InvalidUtf8InTd2Names => "invalid utf8 in td2 names",
            Self::Keyid => "keyId",
            Self::Lengthofrecord => "lengthOfRecord",
            Self::NfcEvidence => "nfc_evidence",
            Self::NfcEvidenceAaSignature => "nfc_evidence.aa_signature",
            Self::NfcEvidenceAuthData => "nfc_evidence.auth_data",
            Self::NfcEvidenceCaProof => "nfc_evidence.ca_proof",
            Self::NfcEvidenceCaProofChallengeNonce => "nfc_evidence.ca_proof.challenge_nonce",
            Self::NfcEvidenceCaProofMacAlg => "nfc_evidence.ca_proof.mac_alg",
            Self::NfcEvidenceCaProofNonceMac => "nfc_evidence.ca_proof.nonce_mac",
            Self::NfcEvidenceCardAccess => "nfc_evidence.card_access",
            Self::NfcEvidenceCom => "nfc_evidence.com",
            Self::NfcEvidenceDg1 => "nfc_evidence.dg1",
            Self::NfcEvidenceDg11 => "nfc_evidence.dg11",
            Self::NfcEvidenceDg12 => "nfc_evidence.dg12",
            Self::NfcEvidenceDg14 => "nfc_evidence.dg14",
            Self::NfcEvidenceDg15 => "nfc_evidence.dg15",
            Self::NfcEvidenceDg2 => "nfc_evidence.dg2",
            Self::NfcEvidenceSod => "nfc_evidence.sod",
            Self::Nrfeaturepoints => "nrFeaturePoints",
            Self::Numberoffacialimages => "numberOfFacialImages",
            Self::PaceKeySeed => "pace_key_seed",
            Self::Parameterid => "parameterId",
            Self::PassChipId => "pass_chip_id",
            Self::PassDg11Hash => "pass_dg11_hash",
            Self::PassDg12Hash => "pass_dg12_hash",
            Self::PassDg1Hash => "pass_dg1_hash",
            Self::PassDg2Hash => "pass_dg2_hash",
            Self::PassDocCompositeHash => "pass_doc_composite_hash",
            Self::PassDocNumberHash => "pass_doc_number_hash",
            Self::PhotoAad => "photo_aad",
            Self::PhotoAes256Key => "photo_aes256_key",
            Self::PhotoCipherDigest => "photo_cipher_digest",
            Self::PhotoDigest => "photo_digest",
            Self::PhotoPlainBytes => "photo_plain_bytes",
            Self::PhotoTag => "photo_tag",
            Self::PhotoUrl => "photo_url",
            Self::PkSubject => "pk_subject",
            Self::Pkcs7DerToPemPemUtf8 => "pkcs7_der_to_pem: PEM utf8",
            Self::Pkcs7DerToPemEncodePemPkcs7 => "pkcs7_der_to_pem: encode PEM PKCS7",
            Self::Pkcs7DerToPemParsePkcs7Der => "pkcs7_der_to_pem: parse PKCS7 DER",
            Self::Pkcs7SignerCertSummariesAllocateCertStack => {
                "pkcs7_signer_cert_summaries: allocate cert stack"
            }
            Self::Pkcs7SignerCertSummariesExtractSignerCerts => {
                "pkcs7_signer_cert_summaries: extract signer certs"
            }
            Self::Pkcs7SignerCertSummariesParsePkcs7Der => {
                "pkcs7_signer_cert_summaries: parse PKCS7 DER"
            }
            Self::Pkcs7SignerCertSummariesSignerCertDerEncode => {
                "pkcs7_signer_cert_summaries: signer cert DER encode"
            }
            Self::PolicyScan => "policy_scan",
            Self::Poseangle => "poseAngle",
            Self::Poseangleuncertainty => "poseAngleUncertainty",
            Self::PublicKeyDerToPemPemUtf8 => "public_key_der_to_pem: PEM utf8",
            Self::PublicKeyDerToPemEncodePemKey => "public_key_der_to_pem: encode PEM key",
            Self::PublicKeyDerToPemParseSpkiDer => "public_key_der_to_pem: parse SPKI DER",
            Self::Quality => "quality",
            Self::SecureMessagingErrorVariant => "secure_messaging_error_variant",
            Self::SecureMessagingUnwrap => "secure_messaging_unwrap",
            Self::SessionId => "session_id",
            Self::Sourcetype => "sourceType",
            Self::StorageKey => "storage_key",
            Self::StoragePrefix => "storage_prefix",
            Self::TestCertificate => "test.certificate",
            Self::TestCertificateParams => "test.certificate_params",
            Self::TestCrlSign => "test.crl_sign",
            Self::TestDigestLen => "test.digest_len",
            Self::TestDob => "test.dob",
            Self::TestExpiry => "test.expiry",
            Self::TestHex => "test.hex",
            Self::TestIo => "test.io",
            Self::TestIssuerKey => "test.issuer_key",
            Self::TestIssuerParams => "test.issuer_params",
            Self::TestKeyPair => "test.key_pair",
            Self::TestKeypair => "test.keypair",
            Self::TestSampleFingerprint => "test.sample_fingerprint",
            Self::TestSampleIssuerHash => "test.sample_issuer_hash",
            Self::TestSampleSerial => "test.sample_serial",
            Self::TestSampleSki => "test.sample_ski",
            Self::TestSelfSigned => "test.self_signed",
            Self::TestSkiHexLen => "test.ski_hex_len",
            Self::TestSkiParse => "test.ski_parse",
            Self::TestTempdir => "test.tempdir",
            Self::TestAssertion => "test_assertion",
            Self::TestKey => "test_key",
            Self::TestOid => "test_oid",
            Self::TestPatch => "test_patch",
            Self::TestSetup => "test_setup",
            Self::TestSod => "test_sod",
            Self::TestVectorHexDecode => "test_vector_hex_decode",
            Self::TestVectorRead => "test_vector_read",
            Self::TestVectorsRoot => "test_vectors_root",
            Self::TrustStoreIsEmpty => "trust-store is empty",
            Self::TruststoreCrlFingerprint => "truststore.crl.fingerprint",
            Self::TruststoreCrlOpensslFingerprint => "truststore.crl.openssl.fingerprint",
            Self::TruststoreCrlOpensslIssuerHash => "truststore.crl.openssl.issuer_hash",
            Self::TruststoreCrlOpensslIssuerNameDer => "truststore.crl.openssl.issuer_name_der",
            Self::TruststoreCrlOpensslNextUpdate => "truststore.crl.openssl.next_update",
            Self::TruststoreCrlOpensslParseCrl => "truststore.crl.openssl.parse_crl",
            Self::TruststoreCrlOpensslParseRevoked => "truststore.crl.openssl.parse_revoked",
            Self::TruststoreCrlOpensslRevokedSerialToBn => {
                "truststore.crl.openssl.revoked_serial_to_bn"
            }
            Self::TruststoreCrlOpensslThisUpdate => "truststore.crl.openssl.this_update",
            Self::TruststoreCrlParseCrl => "truststore.crl.parse_crl",
            Self::TruststoreCrlParseRevoked => "truststore.crl.parse_revoked",
            Self::TruststoreDscFingerprint => "truststore.dsc.fingerprint",
            Self::TruststoreDscOpensslFingerprint => "truststore.dsc.openssl.fingerprint",
            Self::TruststoreDscOpensslIssuerHash => "truststore.dsc.openssl.issuer_hash",
            Self::TruststoreDscOpensslIssuerNameDer => "truststore.dsc.openssl.issuer_name_der",
            Self::TruststoreDscOpensslNotAfter => "truststore.dsc.openssl.not_after",
            Self::TruststoreDscOpensslNotBefore => "truststore.dsc.openssl.not_before",
            Self::TruststoreDscOpensslParseCertificate => {
                "truststore.dsc.openssl.parse_certificate"
            }
            Self::TruststoreDscOpensslPublicKeyDer => "truststore.dsc.openssl.public_key_der",
            Self::TruststoreDscOpensslPublicKeyExtract => {
                "truststore.dsc.openssl.public_key_extract"
            }
            Self::TruststoreDscOpensslSerialToBn => "truststore.dsc.openssl.serial_to_bn",
            Self::TruststoreDscOpensslSubjectKeyIdentifier => {
                "truststore.dsc.openssl.subject_key_identifier"
            }
            Self::TruststoreDscOpensslSubjectPublicKeyFallback => {
                "truststore.dsc.openssl.subject_public_key_fallback"
            }
            Self::TruststoreDscParseCertificate => "truststore.dsc.parse_certificate",
            Self::TruststoreExtractAkiAuthorityKeyIdentifier => {
                "truststore.extract_aki.authority_key_identifier"
            }
            Self::TruststoreExtractAkiOpensslAuthorityKeyIdentifier => {
                "truststore.extract_aki.openssl.authority_key_identifier"
            }
            Self::TruststoreExtractAkiOpensslParseCertificate => {
                "truststore.extract_aki.openssl.parse_certificate"
            }
            Self::TruststoreExtractAkiParseCertificate => {
                "truststore.extract_aki.parse_certificate"
            }
            Self::TruststoreExtractSkiOpensslParseCertificate => {
                "truststore.extract_ski.openssl.parse_certificate"
            }
            Self::TruststoreExtractSkiOpensslPublicKeyDer => {
                "truststore.extract_ski.openssl.public_key_der"
            }
            Self::TruststoreExtractSkiOpensslPublicKeyExtract => {
                "truststore.extract_ski.openssl.public_key_extract"
            }
            Self::TruststoreExtractSkiOpensslSubjectKeyIdentifier => {
                "truststore.extract_ski.openssl.subject_key_identifier"
            }
            Self::TruststoreExtractSkiOpensslSubjectPublicKeyFallback => {
                "truststore.extract_ski.openssl.subject_public_key_fallback"
            }
            Self::TruststoreExtractSkiParseCertificate => {
                "truststore.extract_ski.parse_certificate"
            }
            Self::TruststoreExtractSkiSubjectKeyIdentifier => {
                "truststore.extract_ski.subject_key_identifier"
            }
            Self::TruststoreExtractSkiSubjectPublicKeyFallback => {
                "truststore.extract_ski.subject_public_key_fallback"
            }
            Self::TruststoreIssuerHashCertificate => "truststore.issuer_hash.certificate",
            Self::TruststoreIssuerHashCrl => "truststore.issuer_hash.crl",
            Self::TruststoreIssuerHashOpensslCertificate => {
                "truststore.issuer_hash.openssl.certificate"
            }
            Self::TruststoreIssuerHashOpensslCertificateIssuerDer => {
                "truststore.issuer_hash.openssl.certificate_issuer_der"
            }
            Self::TruststoreIssuerHashOpensslCrl => "truststore.issuer_hash.openssl.crl",
            Self::TruststoreIssuerHashOpensslCrlIssuerDer => {
                "truststore.issuer_hash.openssl.crl_issuer_der"
            }
            Self::TruststoreIssuerHashOpensslParseCertificate => {
                "truststore.issuer_hash.openssl.parse_certificate"
            }
            Self::TruststoreIssuerHashOpensslParseCrl => "truststore.issuer_hash.openssl.parse_crl",
            Self::TruststoreIssuerHashParseCertificate => {
                "truststore.issuer_hash.parse_certificate"
            }
            Self::TruststoreIssuerHashParseCrl => "truststore.issuer_hash.parse_crl",
            Self::TruststoreResolveDscParseSignerCertificate => {
                "truststore.resolve_dsc.parse_signer_certificate"
            }
            Self::TruststoreSerial => "truststore.serial",
            Self::ValidatorFullTestBuildRsaPublicKey => "validator/full test: build RSA public key",
            Self::ValidatorFullTestConvertPublicKeyToPkey => {
                "validator/full test: convert public key to PKey"
            }
            Self::ValidatorFullTestCopyRsaExponentComponent => {
                "validator/full test: copy RSA exponent component"
            }
            Self::ValidatorFullTestCopyRsaModulusComponent => {
                "validator/full test: copy RSA modulus component"
            }
            Self::ValidatorFullTestGenerateRsaKey => "validator/full test: generate RSA key",
            Self::ValidatorFullTestPrivateEncryptSignature => {
                "validator/full test: private encrypt signature"
            }
            Self::Version => "version",
            Self::Versionnumber => "versionNumber",
            Self::X509DerToPemPemUtf8 => "x509_der_to_pem: PEM utf8",
            Self::X509DerToPemEncodePemCert => "x509_der_to_pem: encode PEM cert",
            Self::X509DerToPemParseDerCert => "x509_der_to_pem: parse DER cert",
            Self::X509FromDerParseX509Certificate => "x509::from_der parse_x509_certificate",
            Self::X509FromPemPemTagCheck => "x509::from_pem PEM tag check",
            Self::X509FromPemParsePem => "x509::from_pem parse PEM",
            Self::Dg1Td1IssuingStateOrOrganization => "DG1.TD1.issuing_state_or_organization",
            Self::Dg1Td1Nationality => "DG1.TD1.nationality",
            Self::Dg1Td2IssuingStateOrOrganization => "DG1.TD2.issuing_state_or_organization",
            Self::Dg1Td2Nationality => "DG1.TD2.nationality",
            Self::Dg1Td3IssuingStateOrOrganization => "DG1.TD3.issuing_state_or_organization",
            Self::Dg1Td3Nationality => "DG1.TD3.nationality",
            Self::Dg1MrvaIssuingStateOrOrganization => "DG1.MRVA.issuing_state_or_organization",
            Self::Dg1MrvaNationality => "DG1.MRVA.nationality",
            Self::Dg1MrvbIssuingStateOrOrganization => "DG1.MRVB.issuing_state_or_organization",
            Self::Dg1MrvbNationality => "DG1.MRVB.nationality",
        })
    }
}
