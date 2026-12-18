package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

func writeAskAnswer(w io.Writer, opts options, heading, answer string) {
	color := askColorEnabled(opts)
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("81"))
	if color {
		fmt.Fprintln(w, title.Render(heading))
	} else {
		fmt.Fprintln(w, heading)
	}
	if strings.TrimSpace(answer) == "" {
		return
	}
	writeAskFormattedText(w, answer, color)
}

func askColorEnabled(opts options) bool {
	return opts.interactive && !opts.noColor && strings.TrimSpace(os.Getenv("NO_COLOR")) == ""
}

func writeAskFormattedText(w io.Writer, text string, color bool) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	bulletStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("78"))
	headingStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("81"))
	for index := 0; index < len(lines); {
		if index+1 < len(lines) && isAskMarkdownTable(lines[index:index+2]) {
			end := index + 2
			for end < len(lines) && strings.Contains(lines[end], "|") {
				end++
			}
			writeAskMarkdownTable(w, lines[index:end], color)
			index = end
			continue
		}
		line := strings.TrimRight(lines[index], " \t")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			fmt.Fprintln(w)
			index++
			continue
		}
		if strings.HasPrefix(trimmed, "### ") || strings.HasPrefix(trimmed, "## ") || strings.HasPrefix(trimmed, "**") && strings.HasSuffix(trimmed, "**") {
			heading := strings.Trim(trimmed, "#*")
			heading = strings.TrimSpace(heading)
			if color {
				fmt.Fprintln(w, headingStyle.Render(heading))
			} else {
				fmt.Fprintln(w, heading)
			}
			index++
			continue
		}
		marker, item, ok := askListItem(trimmed)
		if ok {
			prefix := marker
			if marker == "-" || marker == "*" || marker == "•" {
				prefix = "•"
			}
			if color && prefix == "•" {
				prefix = bulletStyle.Render(prefix)
			}
			indent := strings.Repeat(" ", len(line)-len(strings.TrimLeft(line, " \t")))
			fmt.Fprintf(w, "%s%s %s\n", indent, prefix, strings.TrimSpace(item))
			index++
			continue
		}
		line = strings.ReplaceAll(line, "**", "")
		fmt.Fprintln(w, line)
		index++
	}
}

func askListItem(line string) (string, string, bool) {
	for _, prefix := range []string{"- ", "* ", "• "} {
		if strings.HasPrefix(line, prefix) {
			return prefix[:1], strings.TrimPrefix(line, prefix), true
		}
	}
	for i := 0; i < len(line); i++ {
		if line[i] < '0' || line[i] > '9' {
			break
		}
		if i+1 < len(line) && (line[i+1] == '.' || line[i+1] == ')') && i+2 < len(line) && line[i+2] == ' ' {
			return line[:i+2], line[i+3:], true
		}
	}
	return "", "", false
}

func isAskMarkdownTable(lines []string) bool {
	if len(lines) < 2 || !strings.Contains(lines[0], "|") || !strings.Contains(lines[1], "|") {
		return false
	}
	cells := askTableCells(lines[1])
	if len(cells) < 2 {
		return false
	}
	for _, cell := range cells {
		cell = strings.Trim(cell, " :-")
		if cell != "" {
			return false
		}
	}
	return true
}

func askTableCells(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func writeAskMarkdownTable(w io.Writer, lines []string, color bool) {
	rows := make([][]string, 0, len(lines)-1)
	for _, line := range lines {
		if isAskMarkdownTable([]string{lines[0], line}) && line != lines[0] {
			continue // Markdown alignment separator.
		}
		if strings.Contains(line, "|") {
			rows = append(rows, askTableCells(line))
		}
	}
	if len(rows) == 0 {
		return
	}
	columns := 0
	for _, row := range rows {
		if len(row) > columns {
			columns = len(row)
		}
	}
	widths := make([]int, columns)
	for _, row := range rows {
		for column, cell := range row {
			if len(cell) > widths[column] {
				widths[column] = len(cell)
			}
		}
	}
	for rowIndex, row := range rows {
		cells := make([]string, columns)
		for column := 0; column < columns; column++ {
			cell := ""
			if column < len(row) {
				cell = row[column]
			}
			padded := cell + strings.Repeat(" ", widths[column]-len(cell))
			if rowIndex == 0 && color {
				padded = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("81")).Render(padded)
			}
			cells[column] = padded
		}
		fmt.Fprintln(w, strings.Join(cells, "  "))
		if rowIndex == 0 {
			separators := make([]string, columns)
			for column, width := range widths {
				if width < 1 {
					width = 1
				}
				separators[column] = strings.Repeat("─", width)
			}
			fmt.Fprintln(w, strings.Join(separators, "  "))
		}
	}
}
