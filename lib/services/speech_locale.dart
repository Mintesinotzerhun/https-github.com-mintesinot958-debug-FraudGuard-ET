String speechLocaleForText(String text) {
  final containsAmharic =
      text.runes.any((rune) => rune >= 0x1200 && rune <= 0x137F);
  return containsAmharic ? 'am-ET' : 'en-US';
}
