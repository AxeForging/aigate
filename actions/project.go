package actions

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/AxeForging/aigate/helpers"
	"github.com/AxeForging/aigate/services"
	"github.com/urfave/cli"
	"golang.org/x/term"
)

// ProjectAction gives and takes back the person's yes to what a folder's
// .aigate.yaml opens. Sessions can't: ~/.aigate is hidden from them, so there
// it says that aigate isn't set up.
type ProjectAction struct {
	configSvc *services.ConfigService
}

func NewProjectAction(c *services.ConfigService) *ProjectAction {
	return &ProjectAction{configSvc: c}
}

// Allow says yes for this folder: after a question, or at once with the ID of
// exactly what waits.
func (a *ProjectAction) Allow(c *cli.Context) error {
	if c.Bool("list") {
		return a.list()
	}
	if c.NArg() > 1 {
		return fmt.Errorf("usage: aigate allow project [ID]")
	}
	global, err := a.configSvc.LoadGlobal()
	if err != nil {
		return fmt.Errorf("%w", helpers.ErrNotInitialized)
	}
	workDir, _ := os.Getwd()
	project, err := a.configSvc.ProjectRules(global, workDir, c.String("identity"))
	if err != nil {
		return err
	}
	if len(project.Waiting) == 0 {
		fmt.Println("Nothing in this folder's .aigate.yaml waits for your yes.")
		return nil
	}
	id := c.Args().First()
	again := "To allow that: " + project.YesCommand(c.String("identity"))
	switch {
	case id == project.ID():
	case id != "":
		return fmt.Errorf("that ID is not for what .aigate.yaml asks for now, so nothing was allowed. It would open:\n%s\n%s", listed(project.Waiting), again)
	case !canAsk():
		return fmt.Errorf("there is no terminal to ask in. This folder's .aigate.yaml would open:\n%s\n%s", listed(project.Waiting), again)
	default:
		if !confirmProject(project) {
			fmt.Println("Nothing was allowed.")
			return nil
		}
	}
	allowed := project.Waiting
	if err := project.SayYes(); err != nil {
		return err
	}
	fmt.Printf("Allowed for %s, from the next session on:\n%s\nTake it back with: aigate deny project\n", services.SafeText(tildePath(project.Dir)), listed(allowed))
	return nil
}

func (a *ProjectAction) list() error {
	projects, err := a.configSvc.AllowedProjects()
	if err != nil {
		return err
	}
	if len(projects) == 0 {
		fmt.Println("No folder's .aigate.yaml has a yes from you.")
	}
	for _, p := range projects {
		fmt.Printf("%s\n%s\n", services.SafeText(tildePath(p.Dir)), listed(p.Allowed))
	}
	return nil
}

// Deny takes the yes back; sessions already running keep what they have.
func (a *ProjectAction) Deny(c *cli.Context) error {
	if c.NArg() > 1 {
		return fmt.Errorf("usage: aigate deny project [FOLDER]")
	}
	dir, err := filepath.Abs(c.Args().First()) // empty: this folder
	if err != nil {
		return err
	}
	was, err := a.configSvc.WithdrawYes(dir)
	if err != nil {
		return err
	}
	name := services.SafeText(tildePath(dir))
	if len(was) == 0 {
		fmt.Printf("There is no yes for %s. All of them: aigate allow project --list\n", name)
		return nil
	}
	fmt.Printf("Taken back for %s, from the next session on:\n%s\n", name, listed(was))
	return nil
}

func listed(openings []services.Opening) string {
	return "  " + strings.Join(services.Texts(openings), "\n  ")
}

// canAsk: the person sees the question and can answer it.
func canAsk() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}

// confirmProject shows everything that waits and asks, on stderr. Only a
// clear yes counts.
func confirmProject(project *services.ProjectRules) bool {
	fmt.Fprintf(os.Stderr, "[aigate] This folder's .aigate.yaml wants to open %s your own rules don't:\n", services.Things(len(project.Waiting)))
	for _, text := range services.Texts(project.Waiting) {
		fmt.Fprintf(os.Stderr, "[aigate]   %s\n", text)
	}
	fmt.Fprintf(os.Stderr, "[aigate] Allow %s for this folder from now on? [y/N] ", map[bool]string{true: "it", false: fmt.Sprintf("all %d", len(project.Waiting))}[len(project.Waiting) == 1])
	switch strings.ToLower(newPrompter(false).line()) {
	case "y", "yes":
		return true
	}
	return false
}

// askForProject runs at the start of a session: it asks about what waits, or
// says that it stays out.
func askForProject(project *services.ProjectRules, identityFlag string) {
	if err := project.Forget(); err != nil {
		fmt.Fprintf(os.Stderr, "[aigate] warning: can't update your yes for this folder: %v\n", err)
	}
	n := len(project.Waiting)
	if n == 0 {
		return
	}
	if canAsk() && confirmProject(project) {
		if err := project.SayYes(); err != nil {
			fmt.Fprintf(os.Stderr, "[aigate] warning: %v; it counts for this session only\n", err)
		}
		return
	}
	fmt.Fprintf(os.Stderr, "[aigate] left out %s in .aigate.yaml until you say yes: %s\n", services.Things(n), strings.Join(services.Texts(project.Waiting), "; "))
	fmt.Fprintf(os.Stderr, "[aigate] to say yes, run in this folder, outside a session: %s\n", project.YesCommand(identityFlag))
}

// printProject is the part of `aigate status` about this folder's file.
func printProject(w io.Writer, project *services.ProjectRules) {
	if project.File == nil {
		return
	}
	fmt.Fprintln(w, "This folder's .aigate.yaml (what applies is part of the rules below):") //nolint:errcheck
	if len(project.Allowed)+len(project.Waiting) == 0 {
		fmt.Fprintln(w, "  Opens nothing beyond your own rules") //nolint:errcheck
	}
	if len(project.Allowed) > 0 {
		fmt.Fprintf(w, "  Opens, with your yes (take it back: aigate deny project):\n  %s\n", strings.ReplaceAll(listed(project.Allowed), "\n", "\n  ")) //nolint:errcheck
	}
	if len(project.Waiting) > 0 {
		fmt.Fprintf(w, "  Left out until you say yes (%s):\n  %s\n", project.YesCommand(""), strings.ReplaceAll(listed(project.Waiting), "\n", "\n  ")) //nolint:errcheck
	}
	fmt.Fprintln(w) //nolint:errcheck
}
