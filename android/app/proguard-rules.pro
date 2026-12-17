-dontwarn com.google.mlkit.vision.text.chinese.ChineseTextRecognizerOptions**
-dontwarn com.google.mlkit.vision.text.devanagari.DevanagariTextRecognizerOptions**
-dontwarn com.google.mlkit.vision.text.japanese.JapaneseTextRecognizerOptions**
-dontwarn com.google.mlkit.vision.text.korean.KoreanTextRecognizerOptions**

# ML Kit loads these registrars reflectively during initialization.
-keep class * implements com.google.firebase.components.ComponentRegistrar {
    public <init>();
}
