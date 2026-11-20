package server

func pendingNewIntentSchema() map[string]any {
	fields := map[string]any{}
	for _, key := range []string{"summary", "business_purpose", "normal_behavior", "security_boundary", "hypothesis"} {
		fields[key] = strParam("新的接管意图：" + key + "；继承来源资产范围，不扩大授权")
	}
	for _, key := range []string{"verification_plan", "completion_criteria"} {
		fields[key] = map[string]any{"type": "array", "minItems": 1, "maxItems": 8, "items": strParam("真实验证步骤或完成条件")}
	}
	schema := objSchema(fields, "summary", "business_purpose", "normal_behavior", "security_boundary", "hypothesis", "verification_plan", "completion_criteria")
	schema["additionalProperties"] = false
	return schema
}
