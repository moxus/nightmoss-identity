/**
 * Building blocks of the passwords people choose most often. A length and
 * character-class rule accepts them once digits and symbols are attached
 * ("Password123!"), so they are compared without that decoration.
 */
const COMMON_PARTS = [
  "password", "passwort", "passwd", "pass", "kennwort", "geheim", "secret",
  "admin", "administrator", "root", "user", "login", "guest", "test", "default",
  "welcome", "willkommen", "hello", "hallo", "letmein", "changeme", "change", "me",
  "iloveyou", "loveyou", "love", "ichliebedich", "schatz", "princess", "sunshine",
  "monkey", "dragon", "master", "shadow", "superman", "batman", "pokemon", "starwars",
  "football", "fussball", "baseball", "soccer", "hockey", "liverpool", "bayern",
  "trustno", "access", "whatever", "freedom", "computer", "internet", "samsung", "google",
  "michael", "daniel", "thomas", "andrew", "jordan", "jennifer", "jessica", "charlie", "ashley",
  "qwerty", "qwertz", "qwertyuiop", "qwertzuiop", "azerty", "asdf", "asdfgh", "asdfghjkl",
  "zxcv", "zxcvbn", "zxcvbnm", "yxcv", "yxcvbnm", "qaz", "wsx", "edc", "rfv", "qwe", "asd", "zxc", "yxc",
  "abc", "abcd", "abcdef", "abcdefg", "abcdefgh", "xyz",
  "spring", "summer", "autumn", "winter", "fruehling", "sommer", "herbst",
  "january", "february", "march", "april", "may", "june", "july", "august",
  "september", "october", "november", "december",
  "januar", "februar", "maerz", "mai", "juni", "juli", "oktober", "dezember",
  "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
  "montag", "dienstag", "mittwoch", "donnerstag", "freitag", "samstag", "sonntag",
];
const ONLY_COMMON_PARTS = new RegExp(`^(?:${COMMON_PARTS.join("|")})+$`, "u");
const LOOKALIKES: Readonly<Record<string, string>> = {
  "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
};

/** Whether nothing but common words remains without digits and symbols. */
export const isCommonPassword = (password: string): boolean => {
  const value = password.normalize("NFKC").toLowerCase();
  const letters = (text: string) => text.replaceAll(/[^\p{L}]/gu, "");
  const substituted = value
    .replaceAll(/^[^\p{L}]+|[^\p{L}]+$/gu, "")
    .replaceAll(/[013457@$]/gu, (character) => LOOKALIKES[character] ?? character);
  return ONLY_COMMON_PARTS.test(letters(value)) || ONLY_COMMON_PARTS.test(letters(substituted));
};
