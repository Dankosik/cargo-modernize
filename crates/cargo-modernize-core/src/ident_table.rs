//! L1-prefiltered lookup table mapping rule-filter identifier needles to dense bit indices (`0..512`).

use rustc_hash::FxHashMap;

const MSRV_ATTR_FLAG: u16 = 0x8000;
const BIT_INDEX_MASK: u16 = 0x7FFF;
const NO_FILTER_BIT: u16 = 0x7FFF;
const MAX_FILTER_IDENTS: usize = 512;

/// L1-prefiltered lookup table mapping identifier needles to dense bit indices (`0..512`).
///
/// The two 1 KiB `(first_byte -> len_mask)` and `(last_byte -> len_mask)` tables reject most
/// identifiers in two L1 loads before hashing into `map`.
pub(crate) struct CompiledIdentTable {
    first_byte_len_mask: [u64; 128],
    last_byte_len_mask: [u64; 128],
    map: FxHashMap<&'static str, u16>,
    #[cfg(test)]
    filter_ident_count: usize,
}

impl CompiledIdentTable {
    pub(crate) fn build(
        filter_idents: impl IntoIterator<Item = &'static str>,
        msrv_idents: &[&'static str],
    ) -> Self {
        let mut first_byte_len_mask = [0u64; 128];
        let mut last_byte_len_mask = [0u64; 128];
        let mut map: FxHashMap<&'static str, u16> = FxHashMap::default();
        let mut next: u16 = 0;

        for id in filter_idents {
            if !map.contains_key(id) {
                debug_assert!(
                    (next as usize) < MAX_FILTER_IDENTS,
                    "filter_ident_table exceeded 512 distinct idents; widen ident_bits"
                );
                Self::register_mask(&mut first_byte_len_mask, &mut last_byte_len_mask, id);
                map.insert(id, next);
                next = next.saturating_add(1);
            }
        }

        #[cfg(test)]
        let filter_ident_count = next as usize;

        for &msrv_ident in msrv_idents {
            Self::register_mask(
                &mut first_byte_len_mask,
                &mut last_byte_len_mask,
                msrv_ident,
            );
            map.entry(msrv_ident)
                .and_modify(|v| *v |= MSRV_ATTR_FLAG)
                .or_insert(NO_FILTER_BIT | MSRV_ATTR_FLAG);
        }

        Self {
            first_byte_len_mask,
            last_byte_len_mask,
            map,
            #[cfg(test)]
            filter_ident_count,
        }
    }

    fn register_mask(
        first_byte_len_mask: &mut [u64; 128],
        last_byte_len_mask: &mut [u64; 128],
        id: &str,
    ) {
        let b = id.as_bytes();
        let len = b.len();
        debug_assert!(
            len > 0 && len < 64 && b[0] < 128 && b[len - 1] < 128,
            "filter ident `{id}` must be non-empty ASCII < 64 bytes"
        );
        if len > 0 && len < 64 && b[0] < 128 && b[len - 1] < 128 {
            let bit = 1u64 << len;
            first_byte_len_mask[b[0] as usize] |= bit;
            last_byte_len_mask[b[len - 1] as usize] |= bit;
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.filter_ident_count
    }

    #[inline]
    pub(crate) fn get(&self, ident: &str) -> Option<u16> {
        let b = ident.as_bytes();
        let len = b.len();
        if len == 0 || len >= 64 {
            return None;
        }
        let b0 = b[0] as usize;
        let bl = b[len - 1] as usize;
        let len_bit = 1u64 << len;
        if b0 >= 128
            || bl >= 128
            || (self.first_byte_len_mask[b0] & len_bit) == 0
            || (self.last_byte_len_mask[bl] & len_bit) == 0
        {
            return None;
        }
        let entry = *self.map.get(ident)?;
        let bit = entry & BIT_INDEX_MASK;
        ((bit as usize) < MAX_FILTER_IDENTS).then_some(bit)
    }

    #[inline]
    pub(crate) fn record_ident(
        &self,
        ident: &str,
        ident_bits: &mut [u64; 8],
        has_msrv_attr_ident: &mut bool,
    ) {
        let b = ident.as_bytes();
        let len = b.len();
        if len == 0 || len >= 64 {
            return;
        }
        let b0 = b[0] as usize;
        let bl = b[len - 1] as usize;
        let len_bit = 1u64 << len;
        if b0 >= 128
            || bl >= 128
            || (self.first_byte_len_mask[b0] & len_bit) == 0
            || (self.last_byte_len_mask[bl] & len_bit) == 0
        {
            return;
        }
        if let Some(&entry) = self.map.get(ident) {
            if (entry & MSRV_ATTR_FLAG) != 0 {
                *has_msrv_attr_ident = true;
            }
            let bit = (entry & BIT_INDEX_MASK) as usize;
            if bit < MAX_FILTER_IDENTS {
                ident_bits[bit / 64] |= 1u64 << (bit % 64);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CompiledIdentTable;

    #[test]
    fn maps_filter_idents_and_msrv_flags() {
        let table = CompiledIdentTable::build(["Duration", "from_secs", "Duration"], &["msrv"]);
        assert_eq!(table.len(), 2);
        let dur_bit = table.get("Duration").expect("Duration registered");
        let secs_bit = table.get("from_secs").expect("from_secs registered");
        assert_ne!(dur_bit, secs_bit);
        assert_eq!(table.get("msrv"), None);
        assert_eq!(table.get("unregistered"), None);

        let mut bits = [0u64; 8];
        let mut has_msrv = false;
        table.record_ident("Duration", &mut bits, &mut has_msrv);
        assert!(!has_msrv);
        assert_ne!(bits[dur_bit as usize / 64] & (1u64 << (dur_bit % 64)), 0);

        table.record_ident("msrv", &mut bits, &mut has_msrv);
        assert!(has_msrv);
    }

    #[test]
    fn msrv_ident_also_registered_as_filter_keeps_both_roles() {
        let table = CompiledIdentTable::build(["rustversion"], &["rustversion"]);
        let bit = table.get("rustversion").expect("filter bit preserved");
        let mut bits = [0u64; 8];
        let mut has_msrv = false;
        table.record_ident("rustversion", &mut bits, &mut has_msrv);
        assert!(has_msrv);
        assert_ne!(bits[bit as usize / 64] & (1u64 << (bit % 64)), 0);
    }
}
