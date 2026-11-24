package cloudcred

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDetectRedactedCredentials(t *testing.T) {
	const awsKey = "AKIA0000000000000001"
	const awsSecret = "000000000000000000000000000000000000ABCD"
	const stsKey = "ASIA0000000000000002"
	const stsToken = "fixtureOnlyTemporaryToken0003"
	const aliSecret = "fixtureOnlyAliyunSecret0004"
	const tencentSecret = "fixtureOnlyTencentSecret0005"
	const azureKey = "fixtureOnlyAzureStorageKey0006"
	const gcpKey = "fixtureOnlyGCPKey0007"
	records := []struct {
		text, provider, kind, redacted string
		fields                         int
	}{
		{"AWS_ACCESS_KEY_ID=" + awsKey + "\nAWS_SECRET_ACCESS_KEY=" + awsSecret, "aws", "long_term", "****ABCD", 2},
		{"AccessKeyId=" + stsKey + "\nSecretAccessKey=" + awsSecret + "\nSessionToken=" + stsToken, "aws", "sts_temporary", "****0003", 3},
		{"AccessKeyId=LTAI0000000000000004\nAccessKeySecret=" + aliSecret, "aliyun", "long_term", "****0004", 2},
		{"TmpSecretId=AKID0000000000000005\nTmpSecretKey=" + tencentSecret + "\nToken=" + stsToken, "tencent", "sts_temporary", "****0003", 3},
		{"DefaultEndpointsProtocol=https;AccountName=fixture;AccountKey=" + azureKey, "azure", "long_term", "****0006", 1},
		{`{"type":"service_account","client_email":"fixture@example.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\n` + gcpKey + `\n-----END PRIVATE KEY-----"}`, "gcp", "long_term", "****0007", 1},
	}
	for _, tc := range records {
		t.Run(tc.provider+"/"+tc.kind, func(t *testing.T) {
			out, err := Detect([]byte("synthetic fixture\n\n" + tc.text))
			if err != nil || len(out) != 1 {
				t.Fatalf("expected one credential: %d, %v", len(out), err)
			}
			got := out[0]
			if got.Provider != tc.provider || got.Type != tc.kind || !got.Paired || !got.Complete ||
				len(got.Fields) != tc.fields || got.Fields[len(got.Fields)-1].Value != tc.redacted || got.Fields[0].Line != 3 {
				t.Fatalf("incorrect credential classification: %+v", got)
			}
			data, _ := json.Marshal(got)
			for _, raw := range []string{awsKey, awsSecret, stsKey, stsToken, aliSecret, tencentSecret, azureKey, gcpKey} {
				if strings.Contains(string(data), raw) {
					t.Fatal("unredacted credential serialized")
				}
			}
		})
	}
}

func TestDetectDoesNotPairAmbiguousRecords(t *testing.T) {
	const secret = "AWS_SECRET_ACCESS_KEY=000000000000000000000000000000000000ABCD"
	for _, s := range []string{
		"AKIA0000000000000001\n\n" + secret,
		"AKIA0000000000000001 AKIA0000000000000002\n" + secret,
		"AccessKeyId=LTAI0000000000000004\n" + secret,
		"ASIA0000000000000001\n" + secret,
	} {
		c, err := Detect([]byte(s))
		if err != nil || len(c) == 0 {
			t.Fatalf("materials not recognized: %v", err)
		}
		for _, item := range c {
			if item.Complete {
				t.Fatal("ambiguous or incomplete combination marked complete")
			}
		}
	}
	c, err := Detect([]byte("AWS_SESSION_TOKEN=fixtureOnlyTemporaryToken0003"))
	if err != nil || len(c) != 1 || c[0].Type != "sts_temporary" || c[0].Complete {
		t.Fatal("standalone session token not distinguished")
	}
	c, err = Detect([]byte(`{"type":"service_account","client_email":"fixture@example.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----"}`))
	if err != nil || len(c) != 0 {
		t.Fatal("empty service account key marked as credential")
	}
}

func TestDetectAdjacentAWSProfiles(t *testing.T) {
	for _, header := range []string{"[backup]", `[profile "backup team"]`} {
		s := "[default]\naws_access_key_id=AKIA0000000000000001\naws_secret_access_key=000000000000000000000000000000000000ABCD\n" +
			header + "\naws_access_key_id=AKIA0000000000000002\naws_secret_access_key=000000000000000000000000000000000000EFGH"
		items, err := Detect([]byte(s))
		if err != nil || len(items) != 2 {
			t.Fatalf("expected two credentials for %s: %d, %v", header, len(items), err)
		}
		for i, c := range items {
			if c.Provider != "aws" || !c.Complete || c.Fields[0].Line != 2+i*3 || c.Fields[1].Value != []string{"****ABCD", "****EFGH"}[i] {
				t.Fatalf("profile %d in %s was paired incorrectly", i, header)
			}
		}
	}
}

func TestDetectCompactCredentialArray(t *testing.T) {
	items, err := Detect([]byte(`[{"AccessKeyId":"AKIA0000000000000001","SecretAccessKey":"000000000000000000000000000000000000ABCD"}]`))
	if err != nil || len(items) != 1 || items[0].Provider != "aws" || !items[0].Complete {
		t.Fatalf("compact credential array should yield a complete pair: %d, %v", len(items), err)
	}
}

func TestShellGuardDoesNotSplitCredentialRecord(t *testing.T) {
	script := `set -e
AWS_ACCESS_KEY_ID=AKIA0000000000000001
[ -n "$AWS_ACCESS_KEY_ID" ]
AWS_SECRET_ACCESS_KEY=000000000000000000000000000000000000ABCD`
	items, err := Detect([]byte(script))
	if err != nil || len(items) != 1 || items[0].Provider != "aws" || !items[0].Complete {
		t.Fatalf("shell guard split the credential pair: %d, %v", len(items), err)
	}
}

func TestDetectAlibabaSTSCredentials(t *testing.T) {
	for _, token := range []string{"", `,"SecurityToken":"fixtureOnlyTemporaryToken0003"`} {
		items, err := Detect([]byte(`{"Credentials":{"AccessKeyId":"STS.fixtureOnlyTemporaryId0001","AccessKeySecret":"fixtureOnlyAliyunSecret0004"` + token + `}}`))
		if err != nil || len(items) != 1 {
			t.Fatalf("expected a single Alibaba credential: %d, %v", len(items), err)
		}
		c := items[0]
		if c.Provider != "aliyun" || c.Type != "sts_temporary" || !c.Paired || c.Complete != (token != "") || c.Fields[0].Value != "****0001" {
			t.Fatalf("incorrect temporary credential classification: %+v", c)
		}
	}
}

func TestTencentTemporaryCredentialsRequireToken(t *testing.T) {
	for _, assignment := range []string{
		"TmpSecretId=AKID0000000000000005\nSecretKey=fixtureOnlyTencentSecret0005",
		"SecretId=AKID0000000000000005\nTmpSecretKey=fixtureOnlyTencentSecret0005",
	} {
		for _, suffix := range []string{"", "\nAWS_SESSION_TOKEN=fixtureOnlyTemporaryToken0003", "\nToken=fixtureOnlyTemporaryToken0003"} {
			items, err := Detect([]byte(assignment + suffix))
			wantComplete := strings.HasPrefix(suffix, "\nToken=")
			if err != nil || len(items) == 0 || items[0].Provider != "tencent" || items[0].Type != "sts_temporary" ||
				!items[0].Paired || items[0].Complete != wantComplete {
				t.Fatalf("expected token-dependent Tencent credentials: %+v, %v", items, err)
			}
		}
	}
}

func TestPolicyDecisions(t *testing.T) {
	policies := []Policy{
		{"aws", "identity", json.RawMessage(`{"Statement":[
			{"Effect":"Allow","Action":["iam:*","sts:AssumeRole","s3:Get*"],"Resource":"*"},
			{"Effect":"Deny","Action":"iam:CreatePolicyVersion","Resource":"*"},
			{"Effect":"Deny","Action":"iam:PassRole","Resource":"arn:aws:iam::000000000000:role/restricted","Condition":{"StringEquals":{"example:key":"fixture"}}}
		]}`)},
		{"aws", "boundary", json.RawMessage(`{"Statement":{"Effect":"Allow","NotAction":"sts:*","Resource":"*"}}`)},
		{"aws", "session", json.RawMessage(`{"Statement":{"Effect":"Allow","Action":"iam:*","NotResource":"arn:aws:iam::000000000000:role/excluded"}}`)},
		{"aws", "resource", json.RawMessage(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}}`)},
		{"aliyun", "identity", json.RawMessage(`{"Statement":[{"Effect":"Allow","Action":"ram:AttachPolicyToUser","Resource":"*"}]}`)},
		{"tencent", "identity", json.RawMessage(`{"statement":[{"effect":"allow","action":"name/cam:*","resource":"*"}]}`)},
	}
	const scope = "arn:aws:iam::000000000000:role/"
	checks := []Check{
		{"aws", "iam:PassRole", scope + "permitted"},
		{"aws", "iam:PassRole", scope + "restricted"},
		{"aws", "iam:PassRole", scope + "excluded"},
		{"aws", "iam:CreatePolicyVersion", "arn:aws:iam::000000000000:policy/fixture"},
		{"aws", "sts:AssumeRole", scope + "permitted"},
		{"aws", "s3:GetObject", "arn:aws:s3:::fixture-bucket/object"},
		{"aliyun", "ram:AttachPolicyToUser", "acs:ram::000000000000:user/fixture"},
		{"tencent", "cam:AttachUserPolicy", "qcs::cam::uin/000000000000:uin/000000000001"},
	}
	want := []string{"allow", "indeterminate", "implicit_deny", "explicit_deny", "indeterminate", "implicit_deny", "allow", "allow"}
	report, err := AnalyzePolicies(policies, checks)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range report.Decisions {
		if d.Result != want[i] {
			t.Errorf("decision %d: got %s, want %s", i+1, d.Result, want[i])
		}
	}
	if len(report.Statements) != 8 || !report.Statements[0].WildcardActions || !report.Statements[0].WildcardResources ||
		!report.Statements[0].MissingConditions || len(report.Statements[0].RiskyActions) == 0 || !report.Statements[3].NotAction ||
		!report.Statements[4].NotResource || !report.Decisions[0].Sensitive || report.Decisions[5].Sensitive {
		t.Fatal("policy report lost indicators")
	}
	withoutRoleTrust, err := AnalyzePolicies(policies[:3], checks[4:5])
	if err != nil || withoutRoleTrust.Decisions[0].Result != "implicit_deny" {
		t.Fatalf("boundary did not exclude AssumeRole: %v", err)
	}
}

func TestPolicyDerivesConservativeChecksAndHonorsResourceDeny(t *testing.T) {
	policies := []Policy{
		{"aws", "identity", json.RawMessage(`{"Statement":{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::000000000000:role/fixture"}}`)},
		{"aws", "resource", json.RawMessage(`{"Statement":{"Effect":"Deny","Principal":"*","Action":"iam:PassRole","Resource":"arn:aws:iam::000000000000:role/fixture"}}`)},
	}
	r, err := AnalyzePolicies(policies, nil)
	if err != nil || len(r.Decisions) != 1 || r.Decisions[0].Result != "explicit_deny" ||
		!r.Decisions[0].Sensitive || r.Decisions[0].ResourceSHA == "" {
		t.Fatalf("wrong automatically evaluated policy decision: %v", err)
	}
}

func TestPolicyWildcardIsNotAnAllResourcesDecision(t *testing.T) {
	const blocked = "arn:aws:iam::000000000000:role/restricted"
	policies := []Policy{{"aws", "identity", json.RawMessage(`{"Statement":[
		{"Effect":"Allow","Action":["iam:PassRole","s3:ListAllMyBuckets"],"Resource":"*"},
		{"Effect":"Deny","Action":"iam:PassRole","Resource":"` + blocked + `"}
	]}`)}}
	auto, err := AnalyzePolicies(policies, nil)
	if err != nil || len(auto.Decisions) != 0 || len(auto.Statements) != 2 || !auto.Statements[0].WildcardResources {
		t.Fatalf("wildcard grant should remain a statement indicator: %+v, %v", auto, err)
	}
	explicit, err := AnalyzePolicies(policies, []Check{
		{"aws", "iam:PassRole", "*"},
		{"aws", "iam:PassRole", blocked},
		{"aws", "s3:ListAllMyBuckets", "*"},
	})
	if err != nil || len(explicit.Decisions) != 3 {
		t.Fatalf("expected three policy decisions: %v", err)
	}
	if d := explicit.Decisions; d[0].Result != "indeterminate" || d[0].AllResources ||
		d[1].Result != "explicit_deny" || d[2].Result != "allow" || !d[2].AllResources {
		t.Fatalf("incorrect resource-scoped decisions: %+v", d)
	}
}

func TestPolicySupportsKnownWildcardOnlyActions(t *testing.T) {
	p := Policy{"aws", "identity", json.RawMessage(`{"Statement":{"Effect":"Allow","Action":"ec2:*","Resource":"*"}}`)}
	report, err := AnalyzePolicies([]Policy{p}, []Check{
		{"aws", "ec2:DescribeRegions", "*"},
		{"aws", "ec2:UnknownFixtureAction", "*"},
	})
	if err != nil || len(report.Decisions) != 2 {
		t.Fatalf("expected two policy decisions: %v", err)
	}
	if d := report.Decisions; d[0].Result != "allow" || !d[0].AllResources ||
		d[1].Result != "indeterminate" || d[1].AllResources || !strings.Contains(d[1].Reason, "unknown") {
		t.Fatalf("incorrect action scope decisions: %+v", d)
	}
}
