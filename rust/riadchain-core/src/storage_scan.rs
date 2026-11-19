//! Bounded contract-storage pages shared by native and isolated Charlie hosts.

use crate::contract_value::ContractValue;
use std::borrow::Borrow;
use std::collections::BTreeMap;

pub const MAX_STORAGE_SCAN_ENTRIES: usize = 256;
pub const MAX_STORAGE_SCAN_BYTES: usize = 64 * 1024;
pub const STORAGE_SCAN_SLOT_GAS: u64 = 100;

#[derive(Debug)]
pub struct StorageScanError {
    pub reason: String,
    /// Host-local gas consumed before failure.
    pub gas_used: u64,
}

pub struct StorageScanPage {
    pub value: ContractValue,
    /// Host gas, excluding the Charlie word's fixed native surcharge.
    pub gas_used: u64,
}

/// Build a page from an ordered, deduplicated effective storage range. The
/// iterator must seek to `prefix` (inclusive) or `after` (exclusive). `None`
/// represents a staged deletion and is charged but omitted from the result.
///
/// A page reserves room for its continuation cursor, even on the final page.
/// This keeps each accepted entry independently pageable. An entry that cannot
/// fit with that cursor fails explicitly; callers can read it by its exact key.
/// Selected values may be owned or borrowed. Their immutable allocations are
/// shared in the result after the byte and gas bounds pass.
pub fn storage_scan_page<'a>(
    slots: impl Iterator<Item = (&'a str, Option<&'a ContractValue>)>,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    max_array_length: usize,
    gas_remaining: u64,
) -> Result<StorageScanPage, StorageScanError> {
    storage_scan_page_values(slots, prefix, after, limit, max_array_length, gas_remaining)
}

/// Apply the same page accounting to owned values read from disk-backed state.
pub fn storage_scan_page_values<K: AsRef<str>, V: Borrow<ContractValue>>(
    slots: impl Iterator<Item = (K, Option<V>)>,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    max_array_length: usize,
    gas_remaining: u64,
) -> Result<StorageScanPage, StorageScanError> {
    let mut accrued_slot_gas = 0u64;
    let mut accrued_bytes = 0usize;
    let result = (|| -> Result<StorageScanPage, String> {
        if !(1..=MAX_STORAGE_SCAN_ENTRIES.min(max_array_length)).contains(&limit) {
            return Err("storage-scan@ limit must be between 1 and the bounded page limit".into());
        }
        if after.is_some_and(|cursor| !cursor.starts_with(prefix)) {
            return Err("storage-scan@ cursor must start with its prefix".into());
        }

        let mut selected = Vec::new();
        let mut entry_bytes = 0usize;
        let mut page_bytes = encoded_page_len(0, 0, None)?;
        let mut gas_used = 0u64;
        let mut more = false;
        accrued_bytes = page_bytes;
        check_gas(gas_used, page_bytes, gas_remaining)?;

        for (owned_key, stored) in slots {
            let key = owned_key.as_ref();
            if !key.starts_with(prefix) {
                break;
            }
            // Charge tombstones and the one live lookahead too. Check before
            // examining a stored value or calculating its canonical length.
            gas_used = gas_used
                .checked_add(STORAGE_SCAN_SLOT_GAS)
                .ok_or_else(|| "storage-scan@ gas overflow".to_owned())?;
            accrued_slot_gas = gas_used;
            check_gas(gas_used, page_bytes, gas_remaining)?;
            let Some(stored) = stored else { continue };
            if selected.len() == limit {
                more = true;
                break;
            }
            let stored_bytes = stored.borrow().encoded_len()?;
            let candidate_bytes = encoded_entry_len(key, stored_bytes)?;
            let next_entry_bytes = entry_bytes
                .checked_add(candidate_bytes)
                .ok_or_else(|| "storage-scan@ page size overflow".to_owned())?;
            let next_page_bytes =
                encoded_page_len(selected.len() + 1, next_entry_bytes, Some(key))?;
            accrued_bytes = next_page_bytes;
            if next_page_bytes > MAX_STORAGE_SCAN_BYTES {
                if selected.is_empty() {
                    return Err(
                        "storage-scan@ entry cannot fit with its cursor; use a point read".into(),
                    );
                }
                more = true;
                break;
            }
            // Reserve the cursor for the byte cap, but price the minimum
            // possible terminal envelope until lookahead establishes whether
            // there is another entry. The exact cursor is charged below.
            let minimum_page_bytes = encoded_page_len(selected.len() + 1, next_entry_bytes, None)?;
            check_gas(gas_used, minimum_page_bytes, gas_remaining)?;
            selected.push((owned_key, stored));
            entry_bytes = next_entry_bytes;
            page_bytes = minimum_page_bytes;
        }

        let next = more.then(|| {
            selected
                .last()
                .expect("a continuing page is nonempty")
                .0
                .as_ref()
                .to_owned()
        });
        page_bytes = encoded_page_len(selected.len(), entry_bytes, next.as_deref())?;
        accrued_bytes = page_bytes;
        check_gas(gas_used, page_bytes, gas_remaining)?;
        gas_used += byte_gas(page_bytes);

        let entries = selected
            .into_iter()
            .map(|(key, stored)| {
                ContractValue::record(BTreeMap::from([
                    ("key".to_owned(), ContractValue::string(key.as_ref())?),
                    ("value".to_owned(), stored.borrow().clone()),
                ]))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let value = ContractValue::record(BTreeMap::from([
            ("entries".to_owned(), ContractValue::list(entries)?),
            (
                "next".to_owned(),
                next.map(ContractValue::string)
                    .transpose()?
                    .unwrap_or(ContractValue::Null),
            ),
        ]))?;
        debug_assert_eq!(value.encoded_len()?, page_bytes);
        Ok(StorageScanPage { value, gas_used })
    })();
    result.map_err(|reason| {
        let gas_used = if reason == "Out of gas" {
            gas_remaining
        } else {
            accrued_slot_gas
                .saturating_add(byte_gas(accrued_bytes))
                .min(gas_remaining)
        };
        StorageScanError { reason, gas_used }
    })
}

fn check_gas(slot_gas: u64, page_bytes: usize, remaining: u64) -> Result<(), String> {
    if slot_gas
        .checked_add(byte_gas(page_bytes))
        .is_none_or(|gas| gas > remaining)
    {
        Err("Out of gas".into())
    } else {
        Ok(())
    }
}

fn byte_gas(bytes: usize) -> u64 {
    bytes.div_ceil(32) as u64
}

// ContractValue's canonical CBOR is a tagged tuple. The fixed record keys,
// tuple tags and map headers cost 15 bytes per entry and 18 bytes per page.
// Measuring the borrowed value once avoids repeatedly encoding earlier entries
// as the page grows. Tests compare these lengths with the owning CBOR codec.
fn encoded_entry_len(key: &str, value_bytes: usize) -> Result<usize, String> {
    15usize
        .checked_add(cbor_header_len(key.len()))
        .and_then(|bytes| bytes.checked_add(key.len()))
        .and_then(|bytes| bytes.checked_add(value_bytes))
        .ok_or_else(|| "storage-scan@ entry size overflow".into())
}

fn encoded_page_len(count: usize, entries: usize, next: Option<&str>) -> Result<usize, String> {
    let cursor_bytes = match next {
        None => 2,
        Some(key) => 2usize
            .checked_add(cbor_header_len(key.len()))
            .and_then(|bytes| bytes.checked_add(key.len()))
            .ok_or_else(|| "storage-scan@ cursor size overflow".to_owned())?,
    };
    18usize
        .checked_add(cbor_header_len(count))
        .and_then(|bytes| bytes.checked_add(entries))
        .and_then(|bytes| bytes.checked_add(cursor_bytes))
        .ok_or_else(|| "storage-scan@ page size overflow".into())
}

fn cbor_header_len(length: usize) -> usize {
    match length {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        65_536..=4_294_967_295 => 5,
        _ => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_size_matches_canonical_codec_at_cbor_header_boundaries() {
        for count in [0, 1, 23, 24, 255, 256] {
            for key_len in [3, 23, 24, 255, 256] {
                let values = (0..count)
                    .map(|index| (format!("{index:0>key_len$}"), ContractValue::Null))
                    .collect::<BTreeMap<_, _>>();
                let page = storage_scan_page(
                    values
                        .iter()
                        .map(|(key, value)| (key.as_str(), Some(value))),
                    "",
                    None,
                    MAX_STORAGE_SCAN_ENTRIES,
                    MAX_STORAGE_SCAN_ENTRIES,
                    u64::MAX,
                );
                let page = page.unwrap();
                let entries = page.value.get("entries").unwrap().as_array().unwrap();
                let continues = page.value.get("next").unwrap().as_str().is_some();
                if continues {
                    assert!(entries.len() < count);
                } else {
                    assert_eq!(entries.len(), count);
                }
                let examined = entries.len() + usize::from(continues);
                assert_eq!(
                    page.gas_used,
                    examined as u64 * STORAGE_SCAN_SLOT_GAS
                        + byte_gas(page.value.encoded_len().unwrap())
                );
            }
        }
    }

    #[test]
    fn tombstones_cost_gas_and_null_remains_an_entry() {
        let null = ContractValue::Null;
        let page = storage_scan_page(
            [
                ("p/a", None),
                ("p/b", Some(&null)),
                ("p/c", None),
                ("p/d", Some(&null)),
            ]
            .into_iter(),
            "p/",
            None,
            1,
            256,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(page.value.get("next").unwrap().as_str(), Some("p/b"));
        let entries = page.value.get("entries").unwrap().as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].get("value"), Some(&ContractValue::Null));
        assert_eq!(
            page.gas_used,
            400 + byte_gas(page.value.encoded_len().unwrap())
        );
    }

    #[test]
    fn byte_bound_shortens_pages_and_oversized_entry_fails() {
        let stored = ContractValue::string("x".repeat(33_000)).unwrap();
        let page = storage_scan_page(
            [("p/a", Some(&stored)), ("p/b", Some(&stored))].into_iter(),
            "p/",
            None,
            256,
            256,
            u64::MAX,
        )
        .unwrap();
        assert_eq!(
            page.value.get("entries").unwrap().as_array().unwrap().len(),
            1
        );
        assert_eq!(page.value.get("next").unwrap().as_str(), Some("p/a"));
        assert!(page.value.encoded_len().unwrap() <= MAX_STORAGE_SCAN_BYTES);
        let oversized = ContractValue::string("x".repeat(MAX_STORAGE_SCAN_BYTES)).unwrap();
        assert!(storage_scan_page(
            [("p/a", Some(&oversized))].into_iter(),
            "p/",
            None,
            1,
            256,
            u64::MAX,
        )
        .err()
        .unwrap()
        .reason
        .contains("use a point read"));
    }

    #[test]
    fn rejects_bad_limits_cursors_and_insufficient_gas() {
        for limit in [0, 257] {
            assert!(
                storage_scan_page(std::iter::empty(), "p/", None, limit, 256, u64::MAX).is_err()
            );
        }
        assert!(storage_scan_page(std::iter::empty(), "p/", None, 3, 2, u64::MAX).is_err());
        assert!(
            storage_scan_page(std::iter::empty(), "p/", Some("other/a"), 1, 256, u64::MAX).is_err()
        );
        let stored = ContractValue::Null;
        assert!(storage_scan_page(
            [("p/a", Some(&stored))].into_iter(),
            "p/",
            None,
            1,
            256,
            100,
        )
        .err()
        .unwrap()
        .reason
        .contains("Out of gas"));
        assert!(storage_scan_page(std::iter::empty(), "", None, 1, 256, 0).is_err());
    }

    #[test]
    fn exact_observed_gas_budget_succeeds_with_final_or_continuing_cursor() {
        let stored = ContractValue::Null;
        let key = format!("p/{}", "x".repeat(1_000));
        for count in [1, 2] {
            let scan = |gas| {
                storage_scan_page(
                    [(key.as_str(), Some(&stored)), ("p/z", Some(&stored))]
                        .into_iter()
                        .take(count),
                    "p/",
                    None,
                    1,
                    256,
                    gas,
                )
            };
            let first = scan(u64::MAX).unwrap();
            let repeated = scan(first.gas_used).unwrap();
            assert_eq!(first.value, repeated.value);
            assert_eq!(first.gas_used, repeated.gas_used);
            assert_eq!(scan(first.gas_used - 1).err().unwrap().reason, "Out of gas");
        }
    }

    #[test]
    fn owned_disk_values_preserve_borrowed_pagination_and_metered_failures() {
        let slots = vec![
            ("p/a".to_owned(), None),
            (
                "p/b".to_owned(),
                Some(ContractValue::string("b".repeat(32_768)).unwrap()),
            ),
            (
                "p/c".to_owned(),
                Some(ContractValue::string("c".repeat(32_768)).unwrap()),
            ),
            ("q/a".to_owned(), Some(ContractValue::Bool(true))),
        ];
        for limit in [0, 1, 2, 256] {
            for gas in [0, 100, 200, 1_000, u64::MAX] {
                let borrowed = storage_scan_page(
                    slots
                        .iter()
                        .map(|(key, value)| (key.as_str(), value.as_ref())),
                    "p/",
                    None,
                    limit,
                    256,
                    gas,
                );
                let owned = storage_scan_page_values(
                    slots.clone().into_iter(),
                    "p/",
                    None,
                    limit,
                    256,
                    gas,
                );
                match (borrowed, owned) {
                    (Ok(left), Ok(right)) => {
                        assert_eq!(left.value, right.value);
                        assert_eq!(left.gas_used, right.gas_used);
                    }
                    (Err(left), Err(right)) => {
                        assert_eq!(left.reason, right.reason);
                        assert_eq!(left.gas_used, right.gas_used);
                    }
                    _ => panic!("owned scan changed borrowed behavior"),
                }
            }
        }
    }

    #[test]
    fn page_envelope_depth_limit_is_metered_and_point_value_remains_valid() {
        let mut stored = ContractValue::Null;
        for _ in 0..254 {
            stored = ContractValue::List(vec![stored].into());
        }
        stored.validate().unwrap();
        crate::charlie::CharlieValue::from_contract_value(&stored).unwrap();
        let error = storage_scan_page(
            [("p/a", Some(&stored))].into_iter(),
            "p/",
            None,
            1,
            256,
            10_000,
        )
        .err()
        .unwrap();
        assert!(error.reason.contains("nesting limit"));
        assert!(error.gas_used > STORAGE_SCAN_SLOT_GAS);
    }
}
