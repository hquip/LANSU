package store

// DefaultNoiseRules returns server-side exclusion rules for browser telemetry,
// safe-browsing, OS connectivity checks, and common ad/crash SDK noise hosts.
// Applied when HTTP history or target host queries pass hide_noise=1.
func DefaultNoiseRules() []HostRule {
	hosts := []string{
		// Edge / Microsoft browser & OS background traffic
		"edge.microsoft.com",
		"msedge.net",
		"msn.com",
		"bing.com",
		"config.edge.skype.com",
		"events.data.microsoft.com",
		"msftconnecttest.com",
		"msftncsi.com",
		"windowsupdate.com",
		// Chrome / Google browser telemetry & Safe Browsing
		"optimizationguide-pa.googleapis.com",
		"safebrowsing.googleapis.com",
		"safebrowsingohttpgateway.googleapis.com",
		"update.googleapis.com",
		"clientservices.googleapis.com",
		"content-autofill.googleapis.com",
		"chromefeedcontentsuggestions-pa.googleapis.com",
		"clients1.google.com",
		"clients2.google.com",
		"clients4.google.com",
		"gvt1.com",
		"gvt2.com",
		// Common trackers / crash / ad SDKs
		"doubleclick.net",
		"googletagmanager.com",
		"crashlytics.com",
		"firebaseinstallations.googleapis.com",
		"umeng.com",
		"bugly.qq.com",
		"appsflyer.com",
		"adjust.com",
		"byteoversea.com",
		"snssdk.com",
		"amemv.com",
		"pstatp.com",
		"ibytedtos.com",
	}
	rules := make([]HostRule, 0, len(hosts))
	for _, h := range hosts {
		rules = append(rules, HostRule{Host: h, Subtree: true})
	}
	return rules
}
