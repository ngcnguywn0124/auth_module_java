package com.base.demo_auth_module.modules.session.service;

import org.springframework.stereotype.Component;
import ua_parser.Client;
import ua_parser.Parser;

/** Converts an untrusted User-Agent into a compact, user-facing session label. */
@Component
public class UserAgentDisplayNameService {
    private final Parser parser = new Parser();

    public String displayName(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) return "Thiết bị không xác định";
        String bounded = userAgent.length() > 2000 ? userAgent.substring(0, 2000) : userAgent;
        Client parsed = parser.parse(bounded);
        String browser = compactBrowser(parsed.userAgent == null ? null : parsed.userAgent.family);
        String os = compactOperatingSystem(parsed.os == null ? null : parsed.os.family);
        return browser + " trên " + os;
    }

    private static String compactBrowser(String family) {
        if (family == null || family.isBlank() || "Other".equalsIgnoreCase(family)) return "Trình duyệt khác";
        if (family.startsWith("Chrome")) return "Chrome";
        if (family.startsWith("Edge")) return "Edge";
        if (family.startsWith("Firefox")) return "Firefox";
        if (family.startsWith("Mobile Safari") || family.startsWith("Safari")) return "Safari";
        if (family.startsWith("Opera")) return "Opera";
        return family.length() > 40 ? family.substring(0, 40) : family;
    }

    private static String compactOperatingSystem(String family) {
        if (family == null || family.isBlank() || "Other".equalsIgnoreCase(family)) return "thiết bị khác";
        if (family.startsWith("Windows")) return "Windows";
        if (family.startsWith("Mac OS") || family.startsWith("macOS")) return "macOS";
        if (family.startsWith("iOS")) return "iOS";
        if (family.startsWith("Android")) return "Android";
        if (family.startsWith("Ubuntu")) return "Ubuntu";
        if (family.startsWith("Debian")) return "Debian";
        if (family.startsWith("Fedora")) return "Fedora";
        return family.length() > 40 ? family.substring(0, 40) : family;
    }
}
