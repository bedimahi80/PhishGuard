export const LOCAL_POSSIBLE_DIFFERENT_TERMS = 2;
export const LOCAL_POSSIBLE_HITS = 3;
export const LOCAL_LIKELY_DIFFERENT_TERMS = 4;
export const LOCAL_LIKELY_HITS = 8;

export const LOCAL_LEXICON: Record<
  "adult" | "violence" | "gambling" | "drugs" | "harassment_offensive",
  readonly string[]
> = {
  adult: [
    "nude", "nudity", "porn", "porno", "pornography", "explicit",
    "sex", "sexual", "xxx", "camgirl", "webcam", "escort",
    "onlyfans", "fetish", "erotic", "hookup", "sexting", "adult",
    "playboy", "stripclub",
  ],
  violence: [
    "weapon", "gun", "knife", "murder", "kill", "blood", "shoot",
    "shooting", "stab", "bomb", "explosion", "attack", "torture",
    "beheading", "war", "fight", "assault", "riot", "hostage", "slaughter",
  ],
  gambling: [
    "casino", "bet", "bets", "betting", "poker", "slots", "slot",
    "roulette", "blackjack", "jackpot", "bookmaker", "sportsbook",
    "wager", "wagering", "gambling", "lottery", "bingo", "odds",
    "paytable", "stakes",
  ],
  drugs: [
    "cocaine", "heroin", "meth", "methamphetamine", "fentanyl",
    "overdose", "opioid", "marijuana", "cannabis", "weed", "hash",
    "ecstasy", "ketamine", "lsd", "steroids", "drug", "drugs",
    "dealer", "narcos", "smuggle",
  ],
  harassment_offensive: [
    "idiot", "stupid", "moron", "dumb", "loser", "trash",
    "pathetic", "worthless", "scum", "ugly", "hateyou", "bastard",
    "jerk", "shut up", "sucks", "disgusting", "freak", "clown",
    "nonsense", "crap",
  ],
};
