import Foundation

public struct PasswordGeneratorOptions: Equatable, Sendable {
    public var length: Int = 20
    public var includeUppercase: Bool = true
    public var includeLowercase: Bool = true
    public var includeNumbers: Bool = true
    public var includeSymbols: Bool = true
    public var excludeAmbiguous: Bool = false
    public var excludedCharacters: String = ""
    public var customCharset: String = ""

    public init(
        length: Int = 20,
        includeUppercase: Bool = true,
        includeLowercase: Bool = true,
        includeNumbers: Bool = true,
        includeSymbols: Bool = true,
        excludeAmbiguous: Bool = false,
        excludedCharacters: String = "",
        customCharset: String = ""
    ) {
        self.length = length
        self.includeUppercase = includeUppercase
        self.includeLowercase = includeLowercase
        self.includeNumbers = includeNumbers
        self.includeSymbols = includeSymbols
        self.excludeAmbiguous = excludeAmbiguous
        self.excludedCharacters = excludedCharacters
        self.customCharset = customCharset
    }
}

public struct PassphraseOptions: Equatable, Sendable {
    public var wordCount: Int = 6
    public var separator: String = "-"
    public var capitalizeWords: Bool = true
    public var includeNumber: Bool = true

    public init(wordCount: Int = 6, separator: String = "-", capitalizeWords: Bool = true, includeNumber: Bool = true) {
        self.wordCount = wordCount
        self.separator = separator
        self.capitalizeWords = capitalizeWords
        self.includeNumber = includeNumber
    }
}

public enum PasswordStrengthLevel: String, Codable, Sendable {
    case critical = "Critical"
    case weak = "Weak"
    case fair = "Fair"
    case strong = "Strong"
    case fortress = "Fortress"

    public var scoreIndex: Int {
        switch self {
        case .critical: return 0
        case .weak: return 1
        case .fair: return 2
        case .strong: return 3
        case .fortress: return 4
        }
    }
}

public struct PasswordAnalysis: Equatable, Sendable {
    public let entropyBits: Double
    public let level: PasswordStrengthLevel
    public let score: Int // 0...100
    public let warnings: [String]
    public let hasPatterns: Bool
    public let hasRepetition: Bool
}

public enum PasswordEngine {
    private static let uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private static let lowercase = "abcdefghijklmnopqrstuvwxyz"
    private static let numbers = "0123456789"
    private static let symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?/~"
    private static let ambiguous = Set("Il1O0o|`'\"")

    /// Generates an unbiased random integer in 0..<upperBound using CSPRNG rejection sampling.
    public static func secureRandomIndex(upperBound: Int) throws -> Int {
        precondition(upperBound > 0)
        let bound = UInt32(upperBound)
        let limit = UInt32.max - (UInt32.max % bound)
        while true {
            let bytes = try CryptoEngine.randomBytes(count: 4)
            let value = bytes.withUnsafeBytes { $0.load(as: UInt32.self) }
            if value < limit {
                return Int(value % bound)
            }
        }
    }

    public static func generatePassword(options: PasswordGeneratorOptions = PasswordGeneratorOptions()) throws -> String {
        let length = max(4, min(128, options.length))
        var pool: [Character] = []

        if !options.customCharset.isEmpty {
            pool = Array(Set(options.customCharset))
        } else {
            if options.includeUppercase { pool.append(contentsOf: uppercase) }
            if options.includeLowercase { pool.append(contentsOf: lowercase) }
            if options.includeNumbers { pool.append(contentsOf: numbers) }
            if options.includeSymbols { pool.append(contentsOf: symbols) }
        }

        let excludedSet = Set(options.excludedCharacters)
        pool = pool.filter { ch in
            if excludedSet.contains(ch) { return false }
            if options.excludeAmbiguous && ambiguous.contains(ch) { return false }
            return true
        }
        if pool.isEmpty {
            pool = Array(lowercase + numbers)
        }
        pool.sort()

        var chars: [Character] = []
        chars.reserveCapacity(length)

        // Guarantee at least one character from each enabled class when no custom charset is used
        if options.customCharset.isEmpty {
            let classes: [(Bool, String)] = [
                (options.includeUppercase, uppercase),
                (options.includeLowercase, lowercase),
                (options.includeNumbers, numbers),
                (options.includeSymbols, symbols)
            ]
            for (enabled, setStr) in classes where enabled && chars.count < length {
                let filtered = Array(setStr.filter { !excludedSet.contains($0) && (!options.excludeAmbiguous || !ambiguous.contains($0)) })
                if !filtered.isEmpty {
                    let idx = try secureRandomIndex(upperBound: filtered.count)
                    chars.append(filtered[idx])
                }
            }
        }

        while chars.count < length {
            let idx = try secureRandomIndex(upperBound: pool.count)
            chars.append(pool[idx])
        }

        // Cryptographic Fisher-Yates shuffle
        for i in stride(from: chars.count - 1, through: 1, by: -1) {
            let j = try secureRandomIndex(upperBound: i + 1)
            chars.swapAt(i, j)
        }

        return String(chars)
    }

    public static func generatePassphrase(options: PassphraseOptions = PassphraseOptions()) throws -> String {
        let count = max(3, min(16, options.wordCount))
        var words: [String] = []
        words.reserveCapacity(count)
        for _ in 0..<count {
            let idx = try secureRandomIndex(upperBound: offlineWordlist.count)
            let word = offlineWordlist[idx]
            words.append(options.capitalizeWords ? word.capitalized : word)
        }
        if options.includeNumber {
            let num = try secureRandomIndex(upperBound: 1000)
            let targetIdx = try secureRandomIndex(upperBound: words.count)
            words[targetIdx] += String(num)
        }
        return words.joined(separator: options.separator)
    }

    public static func generatePIN(digits: Int = 6) throws -> String {
        let count = max(4, min(16, digits))
        var result = ""
        result.reserveCapacity(count)
        for _ in 0..<count {
            result.append(String(try secureRandomIndex(upperBound: 10)))
        }
        return result
    }

    public static func generateHex(byteCount: Int = 32) throws -> String {
        let bytes = try CryptoEngine.randomBytes(count: max(1, min(256, byteCount)))
        return CryptoEngine.hexEncode(bytes)
    }

    public static func generateToken(byteCount: Int = 32) throws -> String {
        let bytes = try CryptoEngine.randomBytes(count: max(1, min(256, byteCount)))
        return CryptoEngine.base64URLEncode(bytes)
    }

    public static func generateUUID() -> String {
        UUID().uuidString.lowercased()
    }

    public static func generateBulk(count: Int, generator: () throws -> String) throws -> [String] {
        let safeCount = max(1, min(100, count))
        return try (0..<safeCount).map { _ in try generator() }
    }

    // MARK: - Entropy & Pattern Analysis

    public static func analyze(_ password: String) -> PasswordAnalysis {
        if password.isEmpty {
            return PasswordAnalysis(
                entropyBits: 0,
                level: .critical,
                score: 0,
                warnings: ["Password is empty."],
                hasPatterns: false,
                hasRepetition: false
            )
        }

        var warnings: [String] = []
        let chars = Array(password)
        var poolSize = 0
        let hasLower = chars.contains(where: { $0.isLowercase })
        let hasUpper = chars.contains(where: { $0.isUppercase })
        let hasDigit = chars.contains(where: { $0.isNumber })
        let hasSymbol = chars.contains(where: { !$0.isLetter && !$0.isNumber })

        if hasLower { poolSize += 26 }
        if hasUpper { poolSize += 26 }
        if hasDigit { poolSize += 10 }
        if hasSymbol { poolSize += 32 }
        if poolSize == 0 { poolSize = 26 }

        let poolEntropy = Double(chars.count) * log2(Double(poolSize))

        // Shannon entropy over character frequencies
        var freq: [Character: Int] = [:]
        for ch in chars { freq[ch, default: 0] += 1 }
        let len = Double(chars.count)
        let shannonPerChar = freq.values.reduce(0.0) { acc, count in
            let p = Double(count) / len
            return acc - p * log2(p)
        }
        let shannonTotal = shannonPerChar * len

        var effectiveEntropy = min(poolEntropy, shannonTotal * 1.45 + poolEntropy * 0.25)

        // Repetition detection
        var hasRepetition = false
        var runLength = 1
        for i in 1..<chars.count {
            if chars[i] == chars[i - 1] {
                runLength += 1
                if runLength >= 3 { hasRepetition = true }
            } else {
                runLength = 1
            }
        }
        let uniqueRatio = Double(freq.count) / len
        if uniqueRatio < 0.5 && chars.count >= 6 {
            hasRepetition = true
        }
        if hasRepetition {
            effectiveEntropy *= 0.72
            warnings.append("Contains repeated characters or low character diversity.")
        }

        // Pattern detection (keyboard walks, sequences, common weak roots)
        let lower = password.lowercased()
        let weakPatterns = ["1234", "2345", "3456", "4567", "5678", "6789", "0000", "1111", "abcd", "qwerty", "asdf", "zxcv", "password", "admin", "welcome", "letmein", "vault", "iloveyou"]
        var hasPatterns = weakPatterns.contains(where: { lower.contains($0) })

        if !hasPatterns && chars.count >= 4 {
            let scalars = lower.unicodeScalars.map(\.value)
            var ascRun = 1
            var descRun = 1
            for i in 1..<scalars.count {
                if scalars[i] == scalars[i - 1] + 1 {
                    ascRun += 1
                    descRun = 1
                } else if scalars[i] + 1 == scalars[i - 1] {
                    descRun += 1
                    ascRun = 1
                } else {
                    ascRun = 1
                    descRun = 1
                }
                if ascRun >= 4 || descRun >= 4 {
                    hasPatterns = true
                    break
                }
            }
        }

        if hasPatterns {
            effectiveEntropy *= 0.65
            warnings.append("Contains predictable sequences or common dictionary patterns.")
        }

        if chars.count < 8 {
            warnings.append("Too short (minimum 12 characters recommended).")
        } else if chars.count < 12 {
            warnings.append("Consider using at least 12–16 characters.")
        }
        if !hasUpper || !hasLower || !hasDigit {
            warnings.append("Mixing uppercase, lowercase, numbers, and symbols increases resilience.")
        }

        let clampedEntropy = max(0, effectiveEntropy)
        let score = Int(min(100, max(0, round((clampedEntropy / 100.0) * 100.0))))

        let level: PasswordStrengthLevel
        switch clampedEntropy {
        case ..<28: level = .critical
        case 28..<45: level = .weak
        case 45..<65: level = .fair
        case 65..<85: level = .strong
        default: level = .fortress
        }

        return PasswordAnalysis(
            entropyBits: clampedEntropy,
            level: level,
            score: score,
            warnings: warnings,
            hasPatterns: hasPatterns,
            hasRepetition: hasRepetition
        )
    }

    // Embedded offline passphrase wordlist (512 distinct, clear English words — 9 bits/word)
    public static let offlineWordlist: [String] = [
        "acorn", "admiral", "agate", "albatross", "alder", "almanac", "alpaca", "amber",
        "anchor", "anemone", "antler", "anvil", "apricot", "archway", "arctic", "arrow",
        "ashlar", "aspen", "asteroid", "atlas", "atrium", "aurora", "autumn", "avalanche",
        "avocado", "azimuth", "badger", "ballast", "bamboo", "banjo", "banyan", "barley",
        "barnacle", "basalt", "basin", "bastion", "beacon", "beaver", "belfry", "bellows",
        "beryl", "birch", "bison", "blizzard", "blossom", "bobcat", "boulder", "bramble",
        "brazier", "breeze", "brigade", "brimstone", "bristle", "brook", "buckler", "buffalo",
        "bulwark", "buoy", "burrow", "butte", "cabana", "cabinet", "cactus", "cadence",
        "cairn", "caldera", "caliper", "camber", "camel", "camphor", "canal", "canary",
        "candle", "canopy", "canyon", "capstan", "caravan", "carbon", "caribou", "carmine",
        "cascade", "cashew", "castle", "catapult", "cathedral", "cavern", "cedar", "celadon",
        "chalice", "chalk", "chamois", "chapel", "charger", "chariot", "chasm", "chestnut",
        "chimney", "chinook", "chisel", "cinder", "cinnamon", "cipher", "citadel", "citron",
        "claret", "clarinet", "cleaver", "cliff", "clipper", "clover", "cobalt", "cobble",
        "cockatoo", "coconut", "codex", "column", "comet", "compass", "conch", "condor",
        "conifer", "copper", "coral", "cordage", "cornet", "corona", "corridor", "corsair",
        "cottage", "cougar", "courtyard", "cradle", "crane", "crater", "creek", "crescent",
        "crest", "cricket", "crimson", "crocus", "crossbow", "crown", "crucible", "crystal",
        "culvert", "cupola", "curlew", "current", "cutlass", "cyclone", "cypress", "dagger",
        "dahlia", "damask", "dandelion", "daybreak", "decoy", "delta", "derrick", "desert",
        "dewdrop", "diadem", "diamond", "diorama", "dolmen", "dolphin", "domino", "dormer",
        "dragon", "drawbridge", "driftwood", "drizzle", "dromedary", "drumlin", "dune", "dusk",
        "dynamo", "eagle", "earring", "earthen", "ebony", "echo", "eclipse", "edelweiss",
        "egret", "elder", "elephant", "elm", "embankment", "ember", "emerald", "emissary",
        "enclave", "encore", "engine", "enigma", "equinox", "ermine", "escarpment", "estuary",
        "evergreen", "fable", "facade", "falcon", "fallow", "fathom", "feather", "feldspar",
        "fennel", "ferret", "ferry", "fescue", "fiddle", "fieldstone", "filigree", "finch",
        "fjord", "flagon", "flamingo", "flannel", "flint", "flotsam", "flute", "foothill",
        "forest", "forge", "fortress", "fossil", "fountain", "foxglove", "frigate", "frost",
        "fulcrum", "furlong", "furnace", "gable", "galaxy", "galleon", "gallery", "gannet",
        "garden", "garland", "garnet", "garrison", "gateway", "gauntlet", "gazelle", "gecko",
        "geyser", "gibbon", "ginger", "glacier", "glade", "glider", "glint", "gondola",
        "gopher", "gorge", "goshawk", "granary", "granite", "grapnel", "gravel", "grayling",
        "griffin", "grotto", "grove", "gull", "gypsum", "halberd", "halcyon", "halyard",
        "hamlet", "hammer", "hammock", "harbor", "harpoon", "harrier", "harvest", "hatchet",
        "hawthorn", "hazel", "headland", "hearth", "heather", "helios", "helmet", "hemlock",
        "herald", "heron", "hickory", "highland", "hilltop", "hollow", "horizon", "hornet",
        "hospice", "hourglass", "hummingbird", "hummock", "hurricane", "hyacinth", "hydra", "ibex",
        "iceberg", "icicle", "iguana", "impala", "incense", "indigo", "ingot", "inlet",
        "inkwell", "island", "isthmus", "ivory", "jacaranda", "jackal", "jackdaw", "jade",
        "jaguar", "jasmine", "jasper", "javelin", "juniper", "kestrel", "kettle", "keystone",
        "kiln", "kingfisher", "kiosk", "knapsack", "knoll", "koala", "komodo", "krypton",
        "labyrinth", "lacquer", "lagoon", "lancer", "landmark", "lantern", "lapwing", "larch",
        "larder", "larkspur", "lasso", "lattice", "laurel", "lavender", "ledger", "lemming",
        "lemur", "leopard", "lichen", "lighthouse", "lilac", "limestone", "linden", "linnet",
        "lizard", "lobster", "locket", "locomotive", "lodestone", "logbook", "longbow", "lookout",
        "loom", "lotus", "lumber", "lute", "lynx", "macaw", "mackerel", "madrigal",
        "magnet", "magnolia", "magpie", "mahogany", "malachite", "mallard", "mammoth", "mandolin",
        "mangrove", "manor", "mantel", "mantis", "maple", "marble", "marigold", "mariner",
        "marlin", "marmot", "marquee", "marsh", "marten", "mastiff", "meadow", "medallion",
        "meerkat", "melody", "menhir", "mercury", "meridian", "merlin", "mesa", "meteor",
        "mica", "millstone", "mimosa", "minaret", "mineral", "minnow", "mirage", "mistletoe",
        "mistral", "moat", "mockingbird", "monarch", "monolith", "monsoon", "moonbeam", "moorland",
        "moose", "moraine", "mortar", "mosaic", "moss", "mountain", "mulberry", "mustang",
        "myrtle", "narwhal", "nautilus", "nebula", "nectar", "needle", "nettle", "newt",
        "nickel", "nightjar", "nimbus", "nomad", "northstar", "nutmeg", "oasis", "obelisk",
        "obsidian", "ocelot", "ochre", "octave", "octopus", "odyssey", "oleander", "olive",
        "onyx", "opal", "opossum", "oracle", "orchard", "orchid", "oriole", "orion",
        "osprey", "ostrich", "otter", "outpost", "overlook", "owl", "oxbow", "oyster",
        "paddock", "padlock", "pagoda", "paladin", "palisade", "palmetto", "pampas", "panther",
        "papyrus", "parapet", "parchment", "partridge", "passage", "pasture", "pavilion", "peacock",
        "pebble", "pecan", "pedestal", "pegasus", "pelican", "pendulum", "penguin", "pennant",
        "peony", "pepper", "peregrine", "pergola", "peridot", "periscope", "petrel", "pewter",
        "phantom", "pheasant", "phoenix", "piccolo", "pier", "pilgrim", "pillar", "pinnacle",
        "pioneer", "pipit", "pistachio", "pitcher", "placid", "planet", "plateau", "platinum",
        "plover", "plumbline", "plummet", "poplar", "porcelain", "porpoise", "portico", "portrait",
        "prairie", "prism", "promenade", "prospector", "prow", "ptarmigan", "puffin", "pulley",
        "puma", "pumice", "pyramid", "python", "quadrant", "quail", "quarry", "quartz",
        "quasar", "quayside", "quetzal", "quiver", "quokka", "raccoon", "radiant", "radish",
        "rafter", "rainbow", "rampart", "rancher", "raptor", "ravine", "raven", "redwood",
        "reef", "regatta", "reindeer", "relic", "reservoir", "rhubarb", "ridge", "rigging",
        "ripple", "riverbed", "rivet", "roadrunner", "robin", "rockslide", "rosemary", "rotunda"
    ]
}
