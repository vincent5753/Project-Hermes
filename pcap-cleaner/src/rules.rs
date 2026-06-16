//! YAML rule DSL schema, validation, and priority-sorted compilation.
//!
//! Schema (YAML):
//!
//! ```yaml
//! rules:
//!   - name: "drop rogue AP beacons"
//!     weight: 10
//!     match:
//!       bssid: "de:ad:be:ef:00:01"
//!       ssid:  "FreeWifi"
//!     actions:
//!       - { type: drop }
//!
//!   - name: "anonymize client"
//!     weight: 20
//!     match:
//!       any_addr: "aa:bb:cc:dd:ee:ff"
//!     actions:
//!       - { type: rewrite_mac, target: sa, value: "02:00:00:00:00:01" }
//!       - { type: rewrite_ssid, value: "redacted" }
//! ```

use macaddr::MacAddr6;
use serde::Deserialize;

mod mac_serde {
    use macaddr::MacAddr6;
    use serde::{self, Deserialize, Deserializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<MacAddr6, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<MacAddr6>().map_err(serde::de::Error::custom)
    }
}

mod mac_serde_opt {
    use macaddr::MacAddr6;
    use serde::{self, Deserialize, Deserializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<MacAddr6>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<String> = Option::deserialize(deserializer)?;
        match opt {
            Some(s) => s.parse::<MacAddr6>()
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Top-level YAML document.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleFile {
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// A single rule entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Optional human label used only for logging.
    #[serde(default)]
    pub name: Option<String>,

    /// Required priority weight. LOWER = HIGHER priority.
    pub weight: i64,

    /// Match predicate. All specified fields must match (AND semantics).
    /// An empty `match: {}` matches every packet.
    #[serde(default, rename = "match")]
    pub match_set: MatchSet,

    /// Ordered list of actions to execute on match. Must be non-empty.
    pub actions: Vec<Action>,
}

/// Predicate set; all `Some(_)` fields are AND-combined.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchSet {
    /// Match if frame BSSID equals this MAC (logical, resolved via ToDS/FromDS).
    #[serde(default, deserialize_with = "mac_serde_opt::deserialize")]
    pub bssid: Option<MacAddr6>,

    /// Match if frame SA (source address, logical) equals this MAC.
    #[serde(default, deserialize_with = "mac_serde_opt::deserialize")]
    pub sa: Option<MacAddr6>,

    /// Match if frame DA (destination address, logical) equals this MAC.
    #[serde(default, deserialize_with = "mac_serde_opt::deserialize")]
    pub da: Option<MacAddr6>,

    /// Match if frame TA (transmitter address, logical) equals this MAC.
    #[serde(default, deserialize_with = "mac_serde_opt::deserialize")]
    pub ta: Option<MacAddr6>,

    /// Match if frame RA (receiver address, logical) equals this MAC.
    #[serde(default, deserialize_with = "mac_serde_opt::deserialize")]
    pub ra: Option<MacAddr6>,

    /// Match if this MAC appears in ANY of the active Addr1..Addr4 physical fields.
    #[serde(default, deserialize_with = "mac_serde_opt::deserialize")]
    pub any_addr: Option<MacAddr6>,

    /// Match if the SSID information element equals this string (mgmt frames only).
    pub ssid: Option<String>,

    /// Match if the frame is an EAPOL-Key message of this state.
    pub eapol: Option<EapolState>,
}

impl MatchSet {
    /// `true` iff no predicates are set (matches every packet).
    pub fn is_empty(&self) -> bool {
        self.bssid.is_none()
            && self.sa.is_none()
            && self.da.is_none()
            && self.ta.is_none()
            && self.ra.is_none()
            && self.any_addr.is_none()
            && self.ssid.is_none()
            && self.eapol.is_none()
    }
}

/// Action variants. `type:` discriminator in YAML.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Drop the packet immediately; short-circuits further evaluation.
    Drop,

    /// Overwrite a logical MAC address field with the given value.
    RewriteMac {
        target: LogicalAddr,
        #[serde(deserialize_with = "mac_serde::deserialize")]
        value: MacAddr6,
    },

    /// Replace the SSID information element. Triggers buffer reallocation
    /// if the new SSID length differs from the original.
    RewriteSsid {
        value: String,
    },
}

/// Logical MAC selector — resolved to physical Addr1..Addr4 at runtime
/// based on the ToDS/FromDS bits in the Frame Control field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicalAddr {
    /// BSSID — the AP's MAC.
    Bssid,
    /// Source Address — original sender (may differ from TA in WDS / from-AP frames).
    Sa,
    /// Destination Address — final recipient (may differ from RA in WDS / to-AP frames).
    Da,
    /// Transmitter Address — the radio that physically emitted the frame.
    Ta,
    /// Receiver Address — the radio physically receiving the frame.
    Ra,
}

/// EAPOL-Key message classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EapolState {
    /// Message 1: AP → STA, ANonce delivery.
    M1,
    /// Message 2: STA → AP, SNonce + MIC.
    M2,
    /// Message 3: AP → STA, GTK install + MIC + Secure.
    M3,
    /// Message 4: STA → AP, MIC + Secure ACK.
    M4,
    /// Any of M1..M4.
    Any,
}

// ----------------------------------------------------------------------------
// Compilation & validation
// ----------------------------------------------------------------------------

/// Validation error raised at rule-load time. Always fatal.
#[derive(Debug, thiserror::Error)]
pub enum RuleValidationError {
    #[error("rule {index} ({name}): `actions` must contain at least one entry")]
    EmptyActions { index: usize, name: String },

    #[error("rule {index} ({name}): SSID match string is {len} bytes; max 32 per 802.11")]
    SsidMatchTooLong { index: usize, name: String, len: usize },

    #[error("rule {index} ({name}): rewrite_ssid value is {len} bytes; max 32 per 802.11")]
    SsidRewriteTooLong { index: usize, name: String, len: usize },
}

/// Sorted, validated rule list. The pipeline iterates this in order.
#[derive(Debug, Clone)]
pub struct CompiledRules {
    ordered: Vec<Rule>,
}

impl CompiledRules {
    /// Validate every rule, then stable-sort ascending by `weight`.
    /// Lower weight = higher priority. Ties preserve declaration order.
    pub fn from_unsorted(rules: Vec<Rule>) -> Result<Self, RuleValidationError> {
        for (idx, r) in rules.iter().enumerate() {
            Self::validate(idx, r)?;
        }
        let mut ordered = rules;
        ordered.sort_by_key(|r| r.weight); // stable sort -> ties keep input order
        Ok(Self { ordered })
    }

    fn validate(idx: usize, r: &Rule) -> Result<(), RuleValidationError> {
        let name = r.name.clone().unwrap_or_else(|| format!("<unnamed#{idx}>"));

        if r.actions.is_empty() {
            return Err(RuleValidationError::EmptyActions { index: idx, name });
        }

        if let Some(s) = &r.match_set.ssid {
            if s.as_bytes().len() > 32 {
                return Err(RuleValidationError::SsidMatchTooLong {
                    index: idx,
                    name,
                    len: s.as_bytes().len(),
                });
            }
        }

        for a in &r.actions {
            if let Action::RewriteSsid { value } = a {
                if value.as_bytes().len() > 32 {
                    return Err(RuleValidationError::SsidRewriteTooLong {
                        index: idx,
                        name: name.clone(),
                        len: value.as_bytes().len(),
                    });
                }
            }
        }

        Ok(())
    }

    /// Number of loaded rules.
    pub fn len(&self) -> usize {
        self.ordered.len()
    }

    /// `true` if no rules were loaded (pipeline becomes pure passthrough).
    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }

    /// Iterator over rules in priority order (ascending weight).
    pub fn iter(&self) -> std::slice::Iter<'_, Rule> {
        self.ordered.iter()
    }
}

// ----------------------------------------------------------------------------
// Integration glue: convert validation errors into our top-level FatalError.
// ----------------------------------------------------------------------------

impl From<RuleValidationError> for crate::error::FatalError {
    fn from(e: RuleValidationError) -> Self {
        crate::error::FatalError::InvalidRules(e.to_string())
    }
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> MacAddr6 {
        s.parse().unwrap()
    }

    #[test]
    fn parses_full_yaml_document() {
        let yaml = r#"
rules:
  - name: drop-rogue
    weight: 10
    match:
      bssid: "de:ad:be:ef:00:01"
      ssid:  "FreeWifi"
    actions:
      - { type: drop }
  - name: anon-client
    weight: 20
    match:
      any_addr: "aa:bb:cc:dd:ee:ff"
    actions:
      - { type: rewrite_mac, target: sa, value: "02:00:00:00:00:01" }
      - { type: rewrite_ssid, value: "redacted" }
"#;
        let doc: RuleFile = serde_yaml::from_str(yaml).expect("yaml parses");
        assert_eq!(doc.rules.len(), 2);

        let r0 = &doc.rules[0];
        assert_eq!(r0.weight, 10);
        assert_eq!(r0.match_set.bssid, Some(mac("de:ad:be:ef:00:01")));
        assert_eq!(r0.match_set.ssid.as_deref(), Some("FreeWifi"));
        assert!(matches!(r0.actions[0], Action::Drop));

        let r1 = &doc.rules[1];
        assert_eq!(r1.weight, 20);
        assert_eq!(r1.match_set.any_addr, Some(mac("aa:bb:cc:dd:ee:ff")));
        match &r1.actions[0] {
            Action::RewriteMac { target, value } => {
                assert_eq!(*target, LogicalAddr::Sa);
                assert_eq!(*value, mac("02:00:00:00:00:01"));
            }
            other => panic!("unexpected action: {other:?}"),
        }
        match &r1.actions[1] {
            Action::RewriteSsid { value } => assert_eq!(value, "redacted"),
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn one_line_yaml_inline_rule() {
        // The exact form fed by `--rule '<...>'`
        let s = r#"{weight: 0, match: {bssid: "aa:bb:cc:dd:ee:ff"}, actions: [{type: drop}]}"#;
        let r: Rule = serde_yaml::from_str(s).expect("inline rule parses");
        assert_eq!(r.weight, 0);
        assert_eq!(r.match_set.bssid, Some(mac("aa:bb:cc:dd:ee:ff")));
        assert!(matches!(r.actions[0], Action::Drop));
    }

    #[test]
    fn empty_match_block_is_valid_and_matches_everything() {
        let r: Rule = serde_yaml::from_str(
            r#"{weight: 1, match: {}, actions: [{type: drop}]}"#,
        )
            .unwrap();
        assert!(r.match_set.is_empty());
    }

    #[test]
    fn missing_match_block_defaults_to_empty() {
        let r: Rule = serde_yaml::from_str(
            r#"{weight: 1, actions: [{type: drop}]}"#,
        )
            .unwrap();
        assert!(r.match_set.is_empty());
    }

    #[test]
    fn priority_sort_is_ascending_and_stable() {
        let rules = vec![
            mk_rule("a", 30),
            mk_rule("b", 10),
            mk_rule("c", 20),
            mk_rule("d", 10), // tie with "b"; must remain after "b"
        ];
        let c = CompiledRules::from_unsorted(rules).unwrap();
        let names: Vec<_> = c.iter().map(|r| r.name.as_deref().unwrap()).collect();
        assert_eq!(names, vec!["b", "d", "c", "a"]);
    }

    #[test]
    fn rejects_empty_actions() {
        let r = Rule {
            name: Some("bad".into()),
            weight: 0,
            match_set: MatchSet::default(),
            actions: vec![],
        };
        let err = CompiledRules::from_unsorted(vec![r]).unwrap_err();
        assert!(matches!(err, RuleValidationError::EmptyActions { .. }));
    }

    #[test]
    fn rejects_oversized_rewrite_ssid() {
        let r = Rule {
            name: Some("bad".into()),
            weight: 0,
            match_set: MatchSet::default(),
            actions: vec![Action::RewriteSsid { value: "x".repeat(33) }],
        };
        let err = CompiledRules::from_unsorted(vec![r]).unwrap_err();
        assert!(matches!(err, RuleValidationError::SsidRewriteTooLong { len: 33, .. }));
    }

    #[test]
    fn rejects_oversized_match_ssid() {
        let r = Rule {
            name: Some("bad".into()),
            weight: 0,
            match_set: MatchSet {
                ssid: Some("y".repeat(33)),
                ..MatchSet::default()
            },
            actions: vec![Action::Drop],
        };
        let err = CompiledRules::from_unsorted(vec![r]).unwrap_err();
        assert!(matches!(err, RuleValidationError::SsidMatchTooLong { len: 33, .. }));
    }

    #[test]
    fn rejects_unknown_action_type() {
        let yaml = r#"{weight: 1, actions: [{type: explode}]}"#;
        assert!(serde_yaml::from_str::<Rule>(yaml).is_err());
    }

    #[test]
    fn rejects_unknown_match_field() {
        let yaml = r#"{weight: 1, match: {haxx: "yes"}, actions: [{type: drop}]}"#;
        assert!(serde_yaml::from_str::<Rule>(yaml).is_err());
    }

    #[test]
    fn empty_ssid_string_is_allowed() {
        // Hidden-SSID cloak / wildcard probe — must parse successfully.
        let r: Rule = serde_yaml::from_str(
            r#"{weight: 1, match: {ssid: ""}, actions: [{type: drop}]}"#,
        )
            .unwrap();
        assert_eq!(r.match_set.ssid.as_deref(), Some(""));
    }

    #[test]
    fn eapol_state_variants_round_trip() {
        for (s, expected) in [
            ("m1", EapolState::M1),
            ("m2", EapolState::M2),
            ("m3", EapolState::M3),
            ("m4", EapolState::M4),
            ("any", EapolState::Any),
        ] {
            let r: Rule = serde_yaml::from_str(&format!(
                "{{weight: 1, match: {{eapol: {s}}}, actions: [{{type: drop}}]}}"
            ))
                .unwrap();
            assert_eq!(r.match_set.eapol, Some(expected));
        }
    }

    fn mk_rule(name: &str, weight: i64) -> Rule {
        Rule {
            name: Some(name.into()),
            weight,
            match_set: MatchSet::default(),
            actions: vec![Action::Drop],
        }
    }
}