package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"lansu/agent"
	"lansu/c2lab"
	"lansu/db"
	"net/http"
	"strconv"
	actool "xbai/tool"
)

type c2LabSettings struct {
	Enabled  bool   `json:"enabled"`
	Endpoint string `json:"endpoint"`
}

func (s *Server) c2Settings() (c2LabSettings, error) {
	var cfg c2LabSettings
	raw, ok, e := s.m.pg.GetSetting(db.C2LabSetting)
	if e != nil {
		return cfg, e
	}
	if ok && json.Unmarshal([]byte(raw), &cfg) != nil {
		return cfg, errors.New("C2本地配置无效")
	}
	role, e := s.m.pg.GetAgentByKey(db.C2AgentKey)
	if e != nil {
		return cfg, e
	}
	cfg.Enabled = cfg.Enabled && role != nil && role.Enabled
	return cfg, nil
}
func (s *Server) c2Available() bool {
	cfg, e := s.c2Settings()
	if e != nil || !cfg.Enabled || cfg.Endpoint == "" {
		return false
	}
	_, e = c2lab.Endpoint(cfg.Endpoint)
	return e == nil
}
func (s *Server) saveC2Settings(ctx context.Context, cfg c2LabSettings) error {
	if cfg.Endpoint != "" {
		endpoint, e := c2lab.Endpoint(cfg.Endpoint)
		if e != nil {
			return e
		}
		cfg.Endpoint = endpoint
	}
	if cfg.Enabled && cfg.Endpoint == "" {
		return errors.New("开启前先填写本地模拟服务地址")
	}
	tx, e := s.m.pg.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var id int64
	if e = tx.QueryRowContext(ctx, `SELECT id FROM agents WHERE key=$1 FOR UPDATE`, db.C2AgentKey).Scan(&id); e != nil {
		return e
	}
	body, _ := json.Marshal(cfg)
	if _, e = tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, db.C2LabSetting, string(body)); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE agents SET enabled=$2,updated_at=now() WHERE id=$1`, id, cfg.Enabled); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Server) getC2Settings(w http.ResponseWriter, r *http.Request) {
	cfg, e := s.c2Settings()
	if e != nil {
		writeErr(w, 500, "读取C2本地配置失败")
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": cfg.Enabled, "endpoint": cfg.Endpoint, "configured": cfg.Endpoint != "", "mode": "local_simulation", "agent_key": db.C2AgentKey})
}
func (s *Server) putC2Settings(w http.ResponseWriter, r *http.Request) {
	var cfg c2LabSettings
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil {
		writeErr(w, 400, "C2配置无效")
		return
	}
	if e := s.saveC2Settings(r.Context(), cfg); e != nil {
		writeErr(w, 400, e.Error())
		return
	}
	s.getC2Settings(w, r)
}
func (s *Server) probeC2Lab(w http.ResponseWriter, r *http.Request) {
	if !s.c2Available() {
		writeErr(w, 409, "C2 Agent开关未开启或模拟服务未配置")
		return
	}
	cfg, _ := s.c2Settings()
	client, e := c2lab.NewClient(cfg.Endpoint, "settings")
	if e != nil {
		writeErr(w, 409, e.Error())
		return
	}
	result, e := client.Health(r.Context())
	if e != nil {
		writeErr(w, 502, e.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) seedC2Lab() error {
	_, e := s.m.pg.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled,executor,delegatable,max_turns,run_seconds) VALUES($1,'C2 本地联调','默认关闭的本地仿真适配器：模拟WebShell会话上线、心跳、固定观测与回执；待提供实际项目后对接。','assistant',true,false,'native',true,24,180) ON CONFLICT(key) DO NOTHING`, db.C2AgentKey)
	if e != nil {
		return e
	}
	role, e := s.m.pg.GetAgentByKey(db.C2AgentKey)
	if e != nil || role == nil {
		return errors.New("C2角色注册失败")
	}
	if e = s.m.pg.SeedPromptIfEmpty(role.ID, agent.C2LabDefaultPrompt); e != nil {
		return e
	}
	for _, tool := range s.c2LabTools() {
		schema, _ := json.Marshal(tool.Spec().Parameters)
		if e = s.m.pg.SeedTool(tool.Spec().Name, tool.Spec().Description, schema, json.RawMessage(`["c2_agent"]`)); e != nil {
			return e
		}
	}
	return nil
}

func (s *Server) c2LabCaller(ctx context.Context) (c2lab.ControlPlane, error) {
	if !s.c2Available() {
		return nil, errors.New("C2 Agent开关关闭或本地适配器未配置")
	}
	frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
	if frame == nil {
		return nil, errors.New("需要C2本地联调会话")
	}
	conversation, e := s.m.pg.GetConversation(frame.ConversationID)
	if e != nil || conversation == nil || conversation.AgentKey != db.C2AgentKey {
		return nil, errors.New("仅C2 Agent可调用本地适配器")
	}
	cfg, e := s.c2Settings()
	if e != nil {
		return nil, e
	}
	return c2lab.NewClient(cfg.Endpoint, strconv.FormatInt(conversation.ID, 10))
}
func (s *Server) c2LabTools() []actool.Tool {
	return []actool.Tool{
		roTool("c2_lab_health", "检查已开启的本地仿真服务协议和连接，只接受模拟服务。", objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			client, e := s.c2LabCaller(ctx)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			value, e := client.Health(ctx)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			return jsonResult(value)
		}),
		roTool("c2_lab_sessions", "列出模拟WebShell会话的上线和心跳状态，数据明确标记为仿真。", objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			client, e := s.c2LabCaller(ctx)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			value, e := client.Sessions(ctx)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			return jsonResult(value)
		}),
		wrTool("c2_lab_observe", "提交本地模拟会话的固定inventory_fixture观测，沿用稳定request_key幂等获取同一回执；没有命令参数。", objSchema(map[string]any{"session_id": strParam("模拟会话ID"), "request_key": strParam("稳定标识，仅字母数字下划线短横线，最多100字符")}, "session_id", "request_key"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				SessionID string `json:"session_id"`
				Key       string `json:"request_key"`
			}
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&args) != nil {
				return actool.Errorf("观测参数无效"), nil
			}
			client, e := s.c2LabCaller(ctx)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			value, e := client.Observe(ctx, args.SessionID, args.Key)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			return jsonResult(value)
		}),
		roTool("c2_lab_result", "读取当前C2会话自己提交的模拟观测回执，不能读取其他会话的回执。", objSchema(map[string]any{"observation_id": strParam("模拟观测ID")}, "observation_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID string `json:"observation_id"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("回执参数无效"), nil
			}
			client, e := s.c2LabCaller(ctx)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			value, e := client.Observation(ctx, args.ID)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			return jsonResult(value)
		}),
	}
}
