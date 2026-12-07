//! Only listed alternatives produce a choice. Empty/unknown input has no default.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub(super) enum Traffic {
    Wintun,
    Explicit,
}
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub(super) enum Source {
    Https,
    Files,
}
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub(super) enum Target {
    Forward,
    WireGuard,
}
pub(super) const TRAFFIC: &[(&str, Traffic)] = &[("1", Traffic::Wintun), ("2", Traffic::Explicit)];
pub(super) const SOURCE: &[(&str, Source)] = &[("1", Source::Https), ("2", Source::Files)];
pub(super) const TARGET: &[(&str, Target)] =
    &[("forward", Target::Forward), ("wg", Target::WireGuard)];
pub(super) fn parse<T: Copy>(raw: &str, allowed: &[(&str, T)]) -> Option<T> {
    allowed
        .iter()
        .find(|(label, _)| label.eq_ignore_ascii_case(raw.trim()))
        .map(|(_, v)| *v)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_default() {
        for typo in ["", " ", "yes", "takeovre", "3"] {
            assert_eq!(parse(typo, TRAFFIC), None);
            assert_eq!(parse(typo, TARGET), None);
            assert_eq!(parse(typo, SOURCE), None);
        }
        assert_eq!(parse(" WG ", TARGET), Some(Target::WireGuard));
        assert_eq!(parse("WireGarud", TARGET), None);
        assert_eq!(parse("forward", TARGET), Some(Target::Forward));
    }
    #[test]
    fn independent_choices() {
        for (a, traffic) in TRAFFIC {
            for (b, source) in SOURCE {
                assert_eq!(
                    (parse(a, TRAFFIC), parse(b, SOURCE)),
                    (Some(*traffic), Some(*source))
                );
            }
        }
    }
}
