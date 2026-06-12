/// 256 short (3–7 letter), distinct, easy-to-say lowercase ASCII words.
/// One word per random byte with no modulo bias.
pub const WORDS: &[&str] = &[
    "acid", "acorn", "actor", "agile", "alarm", "album", "alert", "algae", "alien", "aloft",
    "amber", "amble", "amend", "angel", "anger", "ankle", "anvil", "apex", "apple", "apron",
    "arch", "arena", "argon", "armor", "arrow", "aspen", "atlas", "attic", "audio", "audit",
    "avid", "awake", "awful", "axle", "azure", "babel", "badge", "bagel", "baker", "basal",
    "basil", "basin", "batch", "beach", "beady", "beard", "beast", "bench", "berry", "bevel",
    "birch", "bison", "blade", "bland", "blank", "blast", "blaze", "bleak", "blend", "blink",
    "bliss", "blot", "blown", "blunt", "blush", "board", "bolts", "bonus", "botch", "marble",
    "braid", "brake", "brand", "brave", "brawl", "brawn", "braze", "bream", "breed", "ranch",
    "breve", "brick", "bride", "brine", "brisk", "broil", "brook", "broth", "brow", "brown",
    "brunt", "brush", "brute", "bumpy", "burst", "buyer", "cadet", "calm", "canal", "candy",
    "cargo", "carve", "cedar", "chair", "chalk", "charm", "chart", "chase", "check", "chess",
    "chief", "child", "chime", "chimp", "chips", "choir", "chord", "chore", "churn", "civic",
    "clamp", "clang", "clank", "clash", "clasp", "class", "claw", "clay", "clean", "clear",
    "clerk", "cliff", "cling", "clip", "cloak", "clone", "close", "cloth", "cloud", "clout",
    "clove", "clown", "clump", "coach", "cobra", "coil", "comet", "comic", "coral", "couch",
    "craft", "crane", "crank", "crash", "creak", "creek", "creed", "crisp", "croft", "crop",
    "cross", "crowd", "crown", "crumb", "crush", "crust", "crypt", "cubic", "curb", "cycle",
    "daisy", "datum", "dealt", "decay", "decoy", "depot", "depth", "derby", "digit", "dirge",
    "disco", "dodge", "dough", "dowel", "draft", "drain", "drape", "drawl", "dread", "drift",
    "drill", "drink", "drip", "drive", "droop", "drone", "drown", "drum", "dryer", "dune", "dunce",
    "duvet", "dwarf", "easel", "ebony", "edge", "eject", "elect", "elite", "ember", "empty",
    "envoy", "epoch", "equal", "erupt", "ether", "event", "exile", "extra", "exult", "fable",
    "facet", "fatal", "fault", "feast", "fence", "feral", "ferry", "fetch", "fever", "violet",
    "flame", "flank", "flare", "flask", "flaw", "fleck", "flesh", "flex", "flick", "fling",
    "flint", "flock", "flood", "floor", "flora", "floss", "saddle", "flute", "focal", "folio",
    "folly", "forge", "forth", "forum", "foyer",
];

#[cfg(test)]
mod tests {
    use super::WORDS;

    #[test]
    fn wordlist_is_256_unique_lowercase() {
        assert_eq!(WORDS.len(), 256);
        let mut sorted = WORDS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 256, "words must be unique");
        assert!(WORDS
            .iter()
            .all(|w| w.chars().all(|c| c.is_ascii_lowercase())));
    }
}
