//go:build lab

package lab

import (
	"bufio"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// scriptedConn is a device that answers each line the cell types with what answer returns (its words and then its prompt, or a
// question with no prompt after it). It echoes the line first, as a device does.
func scriptedConn(answer func(line string) string) (*cliConn, *[]string, *sync.Mutex) {
	out := &syncBuf{}
	pr, pw := io.Pipe()
	var mu sync.Mutex
	var seen []string
	go func() {
		br := bufio.NewReader(pr)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			mu.Lock()
			seen = append(seen, line)
			mu.Unlock()
			_, _ = out.Write([]byte(line + "\r\n" + answer(line)))
		}
	}()
	return &cliConn{out: out, in: pw, close: func() { _ = pw.Close() }}, &seen, &mu
}

// nxosEnv is the L98 environment with the NX-OS hooks of l100_dialect.go, and no device behind it.
func nxosEnv() *l98Env {
	v := &l98Env{l88Env: &l88Env{n: newL88Note(platform{name: "cisco_nxos"}, "tcp"), l: &lab{}}, node: "nx1"}
	v.promptOf = l100NXPromptOf
	v.classify = l100Classify("nxos")
	v.answerAsked = v.l100NXAnswerNo
	return v
}

// A yes/no question leaves no prompt, so a wait that ends only at a prompt waits for ever: for NX-OS it also ends at the question,
// and the question is in the words it returns (that is what grades the line as asked).
func TestWaitPromptEndsOnAQuestionForNXOS(t *testing.T) {
	out := &syncBuf{}
	_, _ = out.Write([]byte("aaa authorization config-commands default group port49 local\r\nThis changes how every command is checked. Do you want to continue? (yes/no) [n] "))
	c := &cliConn{out: out}
	v := nxosEnv()
	said, prompt, ok := v.waitPrompt(c, 0, time.Second)
	if !ok || !strings.Contains(prompt, "(yes/no)") || !strings.Contains(said, "Do you want to continue?") {
		t.Fatalf("the question did not end the wait: %q %q %v", said, prompt, ok)
	}
	if got := v.classifyLine(said); got != "asked" {
		t.Errorf("graded %q", got)
	}
	v.promptOf = nil
	if _, _, ok := v.waitPrompt(c, 0, 300*time.Millisecond); ok {
		t.Fatal("L98's matcher read a question as a prompt: the hook is not needed")
	}
}

// Through paste: the line that is asked is graded asked, the harness answers no once, the next line is typed at the prompt, and
// nothing is typed as an answer by chance.
func TestPasteGradesAQuestionAsAskedAndAnswersNo(t *testing.T) {
	c, seen, mu := scriptedConn(func(line string) string {
		switch line {
		case "aaa authorization config-commands default group port49 local":
			return "Do you want to continue? (yes/no) [n] "
		case "no":
			return "\r\nnx1(config)#"
		case "aaa bogus":
			return "% Invalid command at '^' marker.\r\nnx1(config)#"
		}
		return "nx1(config)#"
	})
	defer c.Close()
	v := nxosEnv()
	o := &l98Obs{Port49d: "stopped"}
	v.paste(c, []string{"aaa accounting default group port49", "aaa authorization config-commands default group port49 local", "aaa bogus", "feature nxapi"}, o)
	var got []string
	for _, l := range o.Lines {
		got = append(got, l.Verdict)
	}
	if want := "accepted asked refused accepted"; strings.Join(got, " ") != want {
		t.Fatalf("verdicts %v, want %s", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(strings.Join(*seen, "|"), "|no|") + btoi((*seen)[len(*seen)-1] == "no"); n != 1 {
		t.Errorf("the harness typed no %d times, want once: %v", n, *seen)
	}
	if !strings.Contains(o.Lines[1].Said, "answered no") {
		t.Errorf("the note does not say the harness answered no: %q", o.Lines[1].Said)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}
