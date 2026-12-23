package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/services"
)

//go:embed templates/*.html.tmpl
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

type Server struct {
	addr      string
	mux       *http.ServeMux
	templates *template.Template
	configSvc *services.ConfigService
	auditSvc  *services.AuditService
}

type Options struct {
	Addr      string
	ConfigSvc *services.ConfigService
	AuditSvc  *services.AuditService
}

func New(opts Options) (*Server, error) {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:8080"
	}
	if opts.ConfigSvc == nil {
		opts.ConfigSvc = services.NewConfigService()
	}
	if opts.AuditSvc == nil {
		opts.AuditSvc = services.NewAuditService(opts.ConfigSvc)
	}
	t, err := template.New("").Funcs(template.FuncMap{"tilde": services.TildePath}).ParseFS(templatesFS, "templates/*.html.tmpl")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	s := &Server{
		addr:      opts.Addr,
		mux:       http.NewServeMux(),
		templates: t,
		configSvc: opts.ConfigSvc,
		auditSvc:  opts.AuditSvc,
	}
	s.routes()
	return s, nil
}

func (s *Server) Addr() string { return s.addr }

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{Addr: s.addr, Handler: s.mux}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) routes() {
	sub, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(sub))))
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/overview", s.handleOverview)
	s.mux.HandleFunc("/api/decisions", s.handleDecisions)
	s.mux.HandleFunc("/api/identities", s.handleIdentities)
}

type overview struct {
	Initialized bool                  `json:"initialized"`
	ConfigPath  string                `json:"config_path"`
	AuditPath   string                `json:"audit_path"`
	Rules       rulesOverview         `json:"rules"`
	Projects    []projectOverview     `json:"projects"`
	Counters    countersOverview      `json:"counters"`
	Events      []services.AuditEvent `json:"events"`
	LastBlocked *services.AuditEvent  `json:"last_blocked,omitempty"`
}

type rulesOverview struct {
	DenyRead     []string `json:"deny_read"`
	DenyExec     []string `json:"deny_exec"`
	AllowNet     []string `json:"allow_net"`
	AllowedPaths []string `json:"allowed_paths"`
}

// projectOverview is what one folder's .aigate.yaml opens beyond the person's
// own rules, and what waits for their yes. The dashboard only shows it.
type projectOverview struct {
	Folder  string   `json:"folder"`
	Allowed []string `json:"allowed"`
	Waiting []string `json:"waiting"`
	Command string   `json:"command,omitempty"` // says yes, run in the folder
	Error   string   `json:"error,omitempty"`   // why no session starts there
}

type countersOverview struct {
	BlockedTotal int            `json:"blocked_total"`
	BlockedToday int            `json:"blocked_today"`
	RunsTotal    int            `json:"runs_total"`
	ByRule       map[string]int `json:"by_rule"`
	BySource     map[string]int `json:"by_source"`
}

func (s *Server) buildOverview() overview {
	cfgPath, _ := s.configSvc.GlobalConfigPath()
	auditPath, _ := s.auditSvc.Path()
	data := overview{
		ConfigPath: cfgPath,
		AuditPath:  auditPath,
		Rules: rulesOverview{
			DenyRead:     []string{},
			DenyExec:     []string{},
			AllowNet:     []string{},
			AllowedPaths: []string{},
		},
		Counters: countersOverview{
			ByRule:   map[string]int{"deny_read": 0, "deny_exec": 0, "allow_net": 0, "judge": 0},
			BySource: map[string]int{},
		},
	}
	cfg, err := s.configSvc.LoadGlobal()
	if err == nil && cfg != nil {
		data.Initialized = true
		data.Rules = rulesFromConfig(*cfg)
	}
	events, err := s.auditSvc.Recent(200)
	if err == nil {
		for _, e := range events {
			data.Events = append(data.Events, services.MaskEvent(e))
		}
	}
	data.Projects = s.projects(cfg, events)
	today := time.Now().Format("2006-01-02")
	for _, event := range data.Events {
		if event.Kind == "run_started" {
			data.Counters.RunsTotal++
			continue
		}
		judged := event.Kind == "judge_decision" && (event.Meta["outcome"] == "deny" || event.Meta["outcome"] == "ask")
		if event.Kind != "blocked" && !judged {
			continue
		}
		data.Counters.BlockedTotal++
		if event.Time.Format("2006-01-02") == today {
			data.Counters.BlockedToday++
		}
		switch {
		case judged:
			data.Counters.ByRule["judge"]++
		case event.Rule != "":
			data.Counters.ByRule[event.Rule]++
		}
		if event.Source != "" {
			data.Counters.BySource[event.Source]++
		}
		if data.LastBlocked == nil || event.Time.After(data.LastBlocked.Time) {
			copyEvent := event
			data.LastBlocked = &copyEvent
		}
	}
	sort.SliceStable(data.Events, func(i, j int) bool {
		return data.Events[i].Time.After(data.Events[j].Time)
	})
	if len(data.Events) > 80 {
		data.Events = data.Events[:80]
	}
	return data
}

// projects looks at the .aigate.yaml of the folders with recent sessions, the
// ones with a yes, and the one the dashboard runs in.
func (s *Server) projects(cfg *domain.Config, events []services.AuditEvent) []projectOverview {
	out := []projectOverview{}
	if cfg == nil {
		return out
	}
	here, _ := os.Getwd()
	folders := []string{here}
	for _, e := range events {
		folders = append(folders, e.WorkDir)
	}
	remembered, _ := s.configSvc.AllowedProjects()
	for _, p := range remembered {
		folders = append(folders, p.Dir)
	}
	seen := map[string]bool{"": true}
	for _, folder := range folders {
		if seen[folder] {
			continue
		}
		seen[folder] = true
		dir := services.CanonicalPath(folder)
		if dir != folder && seen[dir] {
			continue
		}
		seen[dir] = true
		view := projectOverview{Folder: services.SafeText(services.TildePath(dir)), Allowed: []string{}, Waiting: []string{}}
		switch project, err := s.configSvc.ProjectRules(cfg, dir, ""); {
		case err != nil:
			view.Error = services.SafeText(err.Error())
		case project.File == nil:
			continue
		default:
			view.Allowed, view.Waiting = services.Texts(project.Allowed), services.Texts(project.Waiting)
			if len(project.Waiting) > 0 {
				view.Command = project.YesCommand("")
			}
		}
		out = append(out, view)
	}
	return out
}

func rulesFromConfig(cfg domain.Config) rulesOverview {
	// Non-nil copies: empty lists must encode as [], not null.
	return rulesOverview{
		DenyRead:     append([]string{}, cfg.DenyRead...),
		DenyExec:     append([]string{}, cfg.DenyExec...),
		AllowNet:     append([]string{}, cfg.AllowNet...),
		AllowedPaths: append([]string{}, cfg.AllowedPaths...),
	}
}
