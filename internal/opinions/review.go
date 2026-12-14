package opinions

import (
	"fmt"
	"maps"
	"strings"
	"unicode"
)

func (r Run) validateDocuments(docs []Document) error {
	if !r.Forecast {
		return fmt.Errorf("expected a forecast")
	}
	byID, err := r.index()
	if err != nil {
		return err
	}
	packets, err := Assemble(docs)
	if err != nil {
		return err
	}
	if len(packets) != len(byID) {
		return fmt.Errorf("different task counts")
	}
	for _, p := range packets {
		o, ok := byID[p.TaskID]
		_, digest := p.encode()
		if !ok || !p.validMaterial() || p.Scope != o.Scope || digest != o.InputSHA256 || !maps.Equal(p.sourceHashes(), o.SourceSHA256) {
			return fmt.Errorf("documents do not match task %q", p.TaskID)
		}
		if o.Verdict != "FAILED" && !p.validCitations(o.Sources) {
			return fmt.Errorf("invalid references for task %q", p.TaskID)
		}
	}
	return nil
}

func Review(r Run, docs []Document) (string, error) {
	if err := r.validateDocuments(docs); err != nil {
		return "", err
	}
	counts := map[string]int{}
	for _, o := range r.Cases {
		counts[o.Verdict]++
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Прогноз для аналитика · %s · %s\nРешение о закрытии принимает человек.\n", line(r.RunID), line(r.Model))
	for _, group := range []struct{ key, title string }{
		{"EXPLOITABLE", "Проверить в первую очередь"},
		{"NOT_AFFECTED", "Рассмотреть снятие"},
		{"UNKNOWN", "Недостаточно данных"},
		{"FAILED", "Сбой обработки"},
	} {
		fmt.Fprintf(&out, "\n%s — %d\n", group.title, counts[group.key])
		for _, o := range r.Cases {
			if o.Verdict != group.key {
				continue
			}
			fmt.Fprintf(&out, "\n%s · %s\n  %s\n", line(o.TaskID), line(o.Scope), line(o.Reason))
			if o.Missing != "" {
				fmt.Fprintf(&out, "  Не хватает данных — %s\n", line(o.Missing))
			}
			if len(o.Sources) > 0 {
				fmt.Fprintf(&out, "  Источники — %s\n", line(strings.Join(o.Sources, ", ")))
			}
			if q := o.Facts; q != nil {
				if len(q.Added) > 0 {
					fmt.Fprintf(&out, "  Добавлены сведения — %s. Первый прогноз — %s.\n", line(strings.Join(q.Added, ", ")), line(q.InitialVerdict))
				}
				if len(q.Unavailable) > 0 {
					fmt.Fprintf(&out, "  В источнике нет данных — %s\n", line(strings.Join(q.Unavailable, ", ")))
				}
			}
			if o.RetryReason != "" {
				fmt.Fprintf(&out, "  Причина повтора — %s\n", line(o.RetryReason))
			}
		}
	}
	return out.String(), nil
}

func line(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return ' '
		}
		return r
	}, s)
}
