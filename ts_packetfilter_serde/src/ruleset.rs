use alloc::vec::Vec;

use serde::{Deserialize, Deserializer};

use crate::{CowStr, Map, Ruleset, filter_rule::WireRule};

/// Deserialize the unnamed ruleset of a map (Go `MapResponse.PacketFilter`). `null` is `None`.
///
/// Go's rule holds network and capability members side by side, and a rule may have both or neither.
/// One with both becomes two [`FilterRule`](crate::FilterRule)s here, in the same place.
pub fn deserialize_unnamed<'de, D>(deserializer: D) -> Result<Option<Ruleset<'de>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<WireRuleset<'de>>::deserialize(deserializer)?.map(WireRuleset::into_rules))
}

/// Deserialize the named rulesets of a map (Go `MapResponse.PacketFilters`), each as
/// [`deserialize_unnamed`] does. `null` is the empty map.
pub fn deserialize_named<'de, D>(deserializer: D) -> Result<Map<'de>, D::Error>
where
    D: Deserializer<'de>,
{
    let named = crate::deserialize_map(
        deserializer,
        |name: CowStr<'de>, rules: Option<WireRuleset<'de>>| {
            Some((name.0, rules.map(WireRuleset::into_rules)))
        },
    )?;
    Ok(named.unwrap_or_default())
}

/// Go `[]tailcfg.FilterRule`. A `null` element is Go's zero rule, which matches nothing.
#[derive(Deserialize)]
struct WireRuleset<'a>(#[serde(borrow)] Vec<Option<WireRule<'a>>>);

impl<'a> WireRuleset<'a> {
    fn into_rules(self) -> Ruleset<'a> {
        let mut rules = Vec::with_capacity(self.0.len());
        for rule in self.0.into_iter().flatten() {
            rule.push_onto(&mut rules);
        }
        rules
    }
}
