pub const SUPPORTED_LOCALES: &[&str] = &[
    "ar", "de", "en", "es", "fr", "it", "ja", "nl", "pl", "pt", "tr", "zh_CN",
];

pub fn normalize_locale(raw: &str) -> &'static str {
    let norm = raw.trim().replace('-', "_");
    for &loc in SUPPORTED_LOCALES {
        if loc == norm {
            return loc;
        }
    }
    let lower = norm.to_ascii_lowercase();
    if lower.starts_with("zh") {
        return "zh_CN";
    }
    let base = lower.split('_').next().unwrap_or("en");
    for &loc in SUPPORTED_LOCALES {
        if loc == base {
            return loc;
        }
    }
    "en"
}

pub fn catalog_json(locale: &str) -> (&'static str, &'static str) {
    let code = normalize_locale(locale);
    let raw = match code {
        "ar" => include_str!("../i18n/ar.json"),
        "de" => include_str!("../i18n/de.json"),
        "es" => include_str!("../i18n/es.json"),
        "fr" => include_str!("../i18n/fr.json"),
        "it" => include_str!("../i18n/it.json"),
        "ja" => include_str!("../i18n/ja.json"),
        "nl" => include_str!("../i18n/nl.json"),
        "pl" => include_str!("../i18n/pl.json"),
        "pt" => include_str!("../i18n/pt.json"),
        "tr" => include_str!("../i18n/tr.json"),
        "zh_CN" => include_str!("../i18n/zh_CN.json"),
        _ => include_str!("../i18n/en.json"),
    };
    (code, raw)
}
