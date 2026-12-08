package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestCoverageFrontierDimensionsAndCompleteness(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	task, err := d.CreateTask("coverage frontier", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	root := fmt.Sprintf("cf-%d.example.test", time.Now().UnixNano())
	assets := d.Assets()
	host := "www." + root
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: host}); err != nil {
		t.Fatal(err)
	}
	// 两个 in-scope 端点：/a 带参数位置 query:id（留作未覆盖），/b 无参数（标记已覆盖）。
	epA, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: "http://www." + root + ":8080/a", Method: "GET", TaskID: task.ID,
		Params: []map[string]any{{"location": "query", "name": "id"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	epB, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL: "http://www." + root + ":8080/b", Method: "POST", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{epA, epB}) })

	// 身份维度：配置一个身份 user，叠加 anonymous 基线 → IdentityCount=2。
	authID := fmt.Sprintf("cfid-%d", time.Now().UnixNano())
	if _, err := d.Exec(`INSERT INTO task_auth_profiles(id,task_id,metadata,sealed) VALUES($1,$2,$3::jsonb,$4)`, authID, task.ID, `{"label":"user"}`, []byte{0}); err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	// 标记 /b 已覆盖：挂一个 fact 锚点到该端点资产。
	if _, err := es.AddNode(KindFact, map[string]any{"text": "tested b"}, 1, "confirmed", "worker", []int64{epB}); err != nil {
		t.Fatal(err)
	}

	fr, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if fr.TotalRouteMethods != 2 || fr.CoveredRouteMethods != 1 {
		t.Fatalf("路由×方法总数/已覆盖应为 2/1，得 %d/%d", fr.TotalRouteMethods, fr.CoveredRouteMethods)
	}
	if fr.Pct == nil || *fr.Pct != 0.5 {
		t.Fatalf("覆盖率应为 0.5，得 %v", fr.Pct)
	}
	if fr.IdentityCount != 2 {
		t.Fatalf("身份基数应为 2（anonymous+user），得 %d", fr.IdentityCount)
	}
	if fr.FrontierExhausted {
		t.Fatalf("前沿不应已耗尽")
	}
	// 未覆盖前沿 = /a × {anonymous,user} × {query:id} = 2 格。
	if fr.UncoveredCellsTotal != 2 {
		t.Fatalf("未覆盖格总数应为 2，得 %d（cells=%+v）", fr.UncoveredCellsTotal, fr.UncoveredCells)
	}
	var sawUserParam bool
	for _, c := range fr.UncoveredCells {
		if c.Method != "GET" || c.ParamPos != "query:id" {
			t.Fatalf("未覆盖格应指向 /a 的 GET query:id，得 %+v", c)
		}
		if c.Identity == "user" {
			sawUserParam = true
		}
	}
	if !sawUserParam {
		t.Fatalf("未覆盖前沿应展开到身份 user：%+v", fr.UncoveredCells)
	}
	if !CoverageHoldsCompletion(ExplorationModeCover, fr, DefaultCoverageTarget) {
		t.Fatalf("0.5 覆盖率、前沿未耗尽时，覆盖型任务应判定『尚不可收尾』")
	}

	// 再把 /a 也测了 → 前沿耗尽、覆盖率 1.0、不再 hold。
	if _, err := es.AddNode(KindFact, map[string]any{"text": "tested a"}, 1, "confirmed", "worker", []int64{epA}); err != nil {
		t.Fatal(err)
	}
	fr2, err := assets.CoverageFrontier(ctx, task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if !fr2.FrontierExhausted || fr2.Pct == nil || *fr2.Pct != 1.0 || fr2.UncoveredCellsTotal != 0 {
		t.Fatalf("全部覆盖后应 exhausted、pct=1、无未覆盖格，得 %+v", fr2)
	}
	if CoverageHoldsCompletion(ExplorationModeCover, fr2, DefaultCoverageTarget) {
		t.Fatalf("前沿耗尽后不应再 hold")
	}
}

func TestCoverageIntentTextFollowsGoalEdits(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("coverage intent", "原始目标 覆盖率 90%", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='abandoned' WHERE exploration_id=$1 AND kind='goal'`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	gid, err := es.AddGoal(map[string]any{"text": "全站测试 覆盖率 90%"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	goal, _ := es.CoverageIntentText()
	if CoverageTargetFor(goal, "") != 0.90 {
		t.Fatalf("初始阈值应为 0.90，goal=%q", goal)
	}
	if err := es.UpdateGoalPayload(gid, "全站测试 覆盖率 60%", ""); err != nil {
		t.Fatal(err)
	}
	goal, _ = es.CoverageIntentText()
	if CoverageTargetFor(goal, "") != 0.60 {
		t.Fatalf("编辑目标后阈值应跟随为 0.60，goal=%q", goal)
	}
}
