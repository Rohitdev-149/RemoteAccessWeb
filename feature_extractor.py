from urllib.parse import parse_qsl, urlparse


SPECIAL_CHARS = [
    "/", ".", "-", "_", "=", "&", "?", "%", "@", ":", ";",
    "'", "\"", "<", ">", "(", ")", "{", "}", "[", "]", "|",
]

SUSPICIOUS_TOKENS = [
    "select", "union", "insert", "drop", "delete", "sleep", "benchmark",
    "script", "alert", "onerror", "onload", "../", "..\\", "%2e%2e",
    "cmd", "powershell", "/bin/sh", "wget", "curl", "cat", "passwd",
]


def _safe_ratio(value, total):
    return float(value) / float(total) if total else 0.0


def extract_features(url):
    parsed = urlparse(url)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    path = parsed.path or ""
    full = url or ""
    lowered = full.lower()

    features = {
        "feature_001_url_length": len(full),
        "feature_002_host_length": len(parsed.netloc),
        "feature_003_path_length": len(path),
        "feature_004_query_length": len(parsed.query),
        "feature_005_fragment_length": len(parsed.fragment),
        "feature_006_num_query_params": len(query_pairs),
        "feature_007_num_path_segments": len([seg for seg in path.split("/") if seg]),
        "feature_008_num_digits": sum(ch.isdigit() for ch in full),
        "feature_009_num_letters": sum(ch.isalpha() for ch in full),
        "feature_010_num_uppercase": sum(ch.isupper() for ch in full),
        "feature_011_num_lowercase": sum(ch.islower() for ch in full),
        "feature_012_num_special_chars": sum(not ch.isalnum() for ch in full),
        "feature_013_digit_ratio": _safe_ratio(sum(ch.isdigit() for ch in full), len(full)),
        "feature_014_special_ratio": _safe_ratio(sum(not ch.isalnum() for ch in full), len(full)),
        "feature_015_has_https": int(parsed.scheme == "https"),
        "feature_016_has_http": int(parsed.scheme == "http"),
        "feature_017_has_ip_host": int(all(part.isdigit() for part in parsed.hostname.split(".")) if parsed.hostname else 0),
        "feature_018_has_port": int(parsed.port is not None),
        "feature_019_has_query": int(bool(parsed.query)),
        "feature_020_has_fragment": int(bool(parsed.fragment)),
        "feature_021_has_at_symbol": int("@" in full),
        "feature_022_has_percent_encoding": int("%" in full),
        "feature_023_has_double_slash_path": int("//" in path),
        "feature_024_has_traversal": int("../" in lowered or "..\\" in lowered or "%2e%2e" in lowered),
        "feature_025_has_sql_keyword": int(any(token in lowered for token in ("select", "union", "drop", "sleep", "benchmark"))),
        "feature_026_has_script_keyword": int(any(token in lowered for token in ("<script", "javascript:", "onerror", "onload"))),
        "feature_027_has_cmd_keyword": int(any(token in lowered for token in ("cmd", "powershell", "/bin/sh", "wget", "curl"))),
        "feature_028_has_file_keyword": int(any(token in lowered for token in ("passwd", "win.ini", "boot.ini"))),
        "feature_029_num_equals": full.count("="),
        "feature_030_num_ampersands": full.count("&"),
        "feature_031_num_question_marks": full.count("?"),
        "feature_032_num_percents": full.count("%"),
        "feature_033_num_dots": full.count("."),
        "feature_034_num_slashes": full.count("/"),
        "feature_035_num_backslashes": full.count("\\"),
        "feature_036_num_hyphens": full.count("-"),
        "feature_037_num_underscores": full.count("_"),
        "feature_038_num_colons": full.count(":"),
        "feature_039_num_semicolons": full.count(";"),
        "feature_040_num_quotes": full.count("'") + full.count("\""),
        "feature_041_num_angle_brackets": full.count("<") + full.count(">"),
        "feature_042_num_parentheses": full.count("(") + full.count(")"),
        "feature_043_num_braces": full.count("{") + full.count("}"),
        "feature_044_num_brackets": full.count("[") + full.count("]"),
        "feature_045_num_pipes": full.count("|"),
        "feature_046_host_num_dots": parsed.netloc.count("."),
        "feature_047_host_num_hyphens": parsed.netloc.count("-"),
        "feature_048_path_num_dots": path.count("."),
        "feature_049_path_num_slashes": path.count("/"),
        "feature_050_query_num_dots": parsed.query.count("."),
        "feature_051_query_num_slashes": parsed.query.count("/"),
    }

    for index, char in enumerate(SPECIAL_CHARS, start=52):
        features[f"feature_{index:03d}_count_{ord(char)}"] = full.count(char)

    base_index = 52 + len(SPECIAL_CHARS)
    for offset, token in enumerate(SUSPICIOUS_TOKENS, start=1):
        features[f"feature_{base_index + offset - 1:03d}_token_{offset:02d}"] = int(token in lowered)

    next_index = base_index + len(SUSPICIOUS_TOKENS)
    while next_index <= 120:
        features[f"feature_{next_index:03d}_reserved"] = 0
        next_index += 1

    return features
