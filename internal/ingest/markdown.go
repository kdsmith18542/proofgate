package ingest

import (
	"fmt"
	"strings"
)

// proofgateFenceLanguage is the fence info-string word that marks a
// ProofGate metadata block. The word is matched exactly and is case-sensitive.
const proofgateFenceLanguage = "proofgate"

// markdownScan is what a Markdown document contributes to a report: its
// ProofGate metadata blocks and the text of its first H1 heading (outside any
// fenced code block).
type markdownScan struct {
	proofgateBlocks []string
	h1              string
}

// scanMarkdown walks a Markdown document line by line and collects every
// fenced code block whose info string starts with the word "proofgate", plus
// the first ATX H1 heading found outside fenced code blocks.
//
// Backtick and tilde fences of three or more characters are recognised (the
// opening fence may be indented by at most three spaces; a closing fence must
// use the same character, be at least as long, and carry no info string).
// Fences for other languages are skipped, so a "proofgate" line inside an
// ordinary code sample is ignored. The opening fence's indentation is removed
// from content lines, as in CommonMark.
//
// An unterminated "proofgate" fence is an error: the metadata is truncated.
// An unterminated fence for any other language is ignored; it can only hide
// later content, which then fails the "exactly one metadata block" check.
func scanMarkdown(markdown string) (markdownScan, error) {
	lines := splitMarkdownLines(markdown)
	var (
		result      markdownScan
		inFence     bool
		fenceChar   byte
		fenceLen    int
		fenceIndent int
		fenceLine   int
		capturing   bool
		block       []string
	)
	for i, line := range lines {
		if !inFence {
			if char, length, indent, info, ok := openingFence(line); ok {
				inFence = true
				fenceChar = char
				fenceLen = length
				fenceIndent = indent
				fenceLine = i + 1
				capturing = isProofgateInfo(info)
				block = nil
				continue
			}
			if result.h1 == "" {
				if h1, ok := parseATXH1(line); ok {
					result.h1 = h1
				}
			}
			continue
		}

		if isClosingFence(line, fenceChar, fenceLen) {
			if capturing {
				result.proofgateBlocks = append(result.proofgateBlocks, strings.Join(block, "\n"))
			}
			inFence = false
			capturing = false
			block = nil
			continue
		}
		if capturing {
			block = append(block, stripFenceIndent(line, fenceIndent))
		}
	}
	if inFence && capturing {
		return markdownScan{}, fmt.Errorf("unterminated %s fenced code block starting at line %d", proofgateFenceLanguage, fenceLine)
	}
	return result, nil
}

// splitMarkdownLines normalises CRLF and CR line endings and splits the text
// into lines. The original bytes are still what gets hashed.
func splitMarkdownLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

// openingFence reports whether line opens a fenced code block. It returns the
// fence character, its length, the opening indentation and the trimmed info
// string.
func openingFence(line string) (char byte, length, indent int, info string, ok bool) {
	indent = 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
	}
	if indent > 3 || indent >= len(line) {
		return 0, 0, 0, "", false
	}
	char = line[indent]
	if char != '`' && char != '~' {
		return 0, 0, 0, "", false
	}
	end := indent
	for end < len(line) && line[end] == char {
		end++
	}
	length = end - indent
	if length < 3 {
		return 0, 0, 0, "", false
	}
	info = line[end:]
	if char == '`' && strings.ContainsRune(info, '`') {
		// CommonMark: a backtick fence's info string cannot contain a backtick.
		return 0, 0, 0, "", false
	}
	return char, length, indent, strings.TrimSpace(info), true
}

// isProofgateInfo reports whether a fence info string names the proofgate
// metadata language. The first word must be exactly "proofgate"; an optional
// trailing format hint such as "proofgate yaml" is tolerated.
func isProofgateInfo(info string) bool {
	fields := strings.Fields(info)
	return len(fields) > 0 && fields[0] == proofgateFenceLanguage
}

// isClosingFence reports whether line closes a fence of the given character
// and minimum length.
func isClosingFence(line string, char byte, minLen int) bool {
	i := 0
	for i < len(line) && line[i] == ' ' {
		i++
	}
	if i > 3 {
		return false
	}
	j := i
	for j < len(line) && line[j] == char {
		j++
	}
	if j-i < minLen {
		return false
	}
	for ; j < len(line); j++ {
		if line[j] != ' ' && line[j] != '\t' {
			return false
		}
	}
	return true
}

// stripFenceIndent removes up to indent leading spaces from a content line,
// mirroring CommonMark's handling of an indented opening fence.
func stripFenceIndent(line string, indent int) string {
	n := 0
	for n < indent && n < len(line) && line[n] == ' ' {
		n++
	}
	return line[n:]
}

// parseATXH1 returns the text of a level-one ATX heading ("# Title"), with an
// optional closing hash sequence removed. Headings indented four or more
// spaces are code blocks, not headings. Empty headings are ignored.
func parseATXH1(line string) (string, bool) {
	i := 0
	for i < len(line) && line[i] == ' ' {
		i++
	}
	if i > 3 || i >= len(line) || line[i] != '#' {
		return "", false
	}
	if i+1 < len(line) && line[i+1] == '#' {
		// "## ..." and deeper are not H1.
		return "", false
	}
	rest := line[i+1:]
	if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", false
	}
	text := strings.TrimSpace(rest)
	text = strings.TrimRight(text, " \t")
	if strings.HasSuffix(text, "#") {
		// A closing hash sequence only counts when it is the whole content or
		// is preceded by a space or tab ("# C#" keeps its hash).
		j := len(text)
		for j > 0 && text[j-1] == '#' {
			j--
		}
		if j == 0 || text[j-1] == ' ' || text[j-1] == '\t' {
			text = strings.TrimSpace(text[:j])
		}
	}
	if text == "" {
		return "", false
	}
	return text, true
}
