use alloc::{collections::BTreeMap, vec::Vec};
use core::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};

/// Deserialize a list and pass each element through `keep` as it is decoded, so the list is built
/// once. An element for which `keep` returns `None` is left out, and an error fails the decode.
/// `null` is `None`.
pub fn deserialize_list<'de, D, E, T>(
    deserializer: D,
    keep: impl FnMut(E) -> Result<Option<T>, &'static str>,
) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    E: Deserialize<'de>,
{
    struct List<E, F>(F, PhantomData<E>);

    impl<'de, E, T, F> Visitor<'de> for List<E, F>
    where
        E: Deserialize<'de>,
        F: FnMut(E) -> Result<Option<T>, &'static str>,
    {
        type Value = Option<Vec<T>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list or null")
        }

        fn visit_unit<Err>(self) -> Result<Self::Value, Err> {
            Ok(None)
        }

        fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut list = Vec::new();
            while let Some(element) = seq.next_element()? {
                list.extend((self.0)(element).map_err(A::Error::custom)?);
            }
            Ok(Some(list))
        }
    }

    // Not `deserialize_seq`, which refuses `null`. JSON says what a value is.
    deserializer.deserialize_any(List(keep, PhantomData))
}

/// [`deserialize_list`] for the members of a map.
pub fn deserialize_map<'de, D, K, V, T, U>(
    deserializer: D,
    keep: impl FnMut(K, V) -> Option<(T, U)>,
) -> Result<Option<BTreeMap<T, U>>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de>,
    V: Deserialize<'de>,
    T: Ord,
{
    struct Map<K, V, F>(F, PhantomData<(K, V)>);

    impl<'de, K, V, T, U, F> Visitor<'de> for Map<K, V, F>
    where
        K: Deserialize<'de>,
        V: Deserialize<'de>,
        T: Ord,
        F: FnMut(K, V) -> Option<(T, U)>,
    {
        type Value = Option<BTreeMap<T, U>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map or null")
        }

        fn visit_unit<Err>(self) -> Result<Self::Value, Err> {
            Ok(None)
        }

        fn visit_map<A: MapAccess<'de>>(mut self, mut members: A) -> Result<Self::Value, A::Error> {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = members.next_entry()? {
                map.extend((self.0)(key, value));
            }
            Ok(Some(map))
        }
    }

    // Not `deserialize_map`, which refuses `null`. JSON says what a value is.
    deserializer.deserialize_any(Map(keep, PhantomData))
}
