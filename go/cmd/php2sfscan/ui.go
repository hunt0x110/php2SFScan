package main

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

// Terminal palette. 256-colour sequences degrade to no-ops when colour is off.
const (
	ansiReset   = "\x1b[0m"
	ansiDim     = "\x1b[2m"
	ansiStrong  = "\x1b[1;97m"
	ansiNeon    = "\x1b[38;5;46m"
	ansiGlow    = "\x1b[38;5;51m"
	ansiBlue    = "\x1b[38;5;39m"
	ansiMagenta = "\x1b[38;5;201m"
	ansiAmber   = "\x1b[38;5;214m"
	ansiCrimson = "\x1b[38;5;196m"
	ansiSteel   = "\x1b[38;5;244m"
)

type palette struct {
	on bool
}

func newPalette() palette {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return palette{on: false}
	}
	return palette{on: isTerminal(os.Stdout)}
}

func (p palette) paint(text, code string) string {
	if !p.on || code == "" || text == "" {
		return text
	}
	return code + text + ansiReset
}

type boxGlyphs struct {
	tl, tr, bl, br, ml, mr, h, v string
}

var unicodeGlyphs = boxGlyphs{"┌", "┐", "└", "┘", "├", "┤", "─", "│"}
var asciiGlyphs = boxGlyphs{"+", "+", "+", "+", "+", "+", "-", "|"}

// activeGlyphs picks UTF-8 box drawing when the terminal locale supports it.
func activeGlyphs() boxGlyphs {
	lang := strings.ToUpper(os.Getenv("LC_ALL") + os.Getenv("LANG") + os.Getenv("LC_CTYPE"))
	if strings.Contains(lang, "UTF-8") || strings.Contains(lang, "UTF8") {
		return unicodeGlyphs
	}
	if lang == "" && isTerminal(os.Stdout) {
		return unicodeGlyphs
	}
	return asciiGlyphs
}

type segment struct {
	text string
	code string
}

type consoleRow []segment

func panelRow(segments consoleRow, inner int, glyphs boxGlyphs, p palette) string {
	var plain, body strings.Builder
	for _, item := range segments {
		plain.WriteString(item.text)
		body.WriteString(p.paint(item.text, item.code))
	}
	padding := inner - utf8.RuneCountInString(plain.String())
	if padding < 0 {
		padding = 0
	}
	return p.paint(glyphs.v, ansiDim) + body.String() + strings.Repeat(" ", padding) + p.paint(glyphs.v, ansiDim)
}

func frameEdge(leftLabel, rightLabel string, inner int, glyphs boxGlyphs, leftEdge, rightEdge string) string {
	bar := glyphs.h
	left := bar + "[ " + leftLabel + " ]"
	right := "[ " + rightLabel + " ]" + bar
	fill := inner - utf8.RuneCountInString(left) - utf8.RuneCountInString(right)
	if fill < 1 {
		right = bar
		fill = inner - utf8.RuneCountInString(left) - 1
	}
	if fill < 1 {
		fill = 1
	}
	return leftEdge + left + strings.Repeat(bar, fill) + right + rightEdge
}

var logoArt = []string{
	`   ___ _  _ ___ ___ ___  ___  ___  ___`,
	`  | _ \ || | _ \_  ) __|/ __|/ __|/ __|`,
	`  |  _/ __ |  _// /| _| \__ \ (__| (__`,
	`  |_| |_||_|_| /___|_|  |___/\___|\___|`,
}

var logoGlow = []string{ansiNeon, ansiNeon, ansiGlow, ansiBlue}

const consoleInner = 74

// banner renders the frameless operator header shown before a scan and in the menu.
func banner(p palette) string {
	glyphs := activeGlyphs()
	lines := []string{
		"  " + p.paint(frameEdge("php2SFScan :: v"+model.ToolVersion, "LAB ONLY", consoleInner, glyphs, glyphs.tl, glyphs.tr), ansiNeon),
	}
	for index, art := range logoArt {
		lines = append(lines, "  "+panelRow(consoleRow{{"  " + art, logoGlow[index]}}, consoleInner, glyphs, p))
	}
	lines = append(lines,
		"  "+p.paint(frameEdge("Unified Vulnerability Scanner", "Created by "+model.ToolAuthor, consoleInner, glyphs, glyphs.ml, glyphs.mr), ansiGlow),
	)
	left := "  " + model.ToolGitHub
	right := "[ authorized targets only ]  "
	gap := consoleInner - utf8.RuneCountInString(left) - utf8.RuneCountInString(right)
	if gap < 1 {
		gap = 1
	}
	lines = append(lines, "  "+panelRow(consoleRow{{left, ansiSteel}, {strings.Repeat(" ", gap), ""}, {right, ansiMagenta}}, consoleInner, glyphs, p))
	lines = append(lines, "  "+p.paint(glyphs.bl+strings.Repeat(glyphs.h, consoleInner)+glyphs.br, ansiNeon))
	return strings.Join(lines, "\n")
}

type menuItem struct {
	key   string
	label string
	hint  string
}

var menuItems = []menuItem{
	{"1", "Scan a domain", "RECON"},
	{"2", "Scan an IP address", "NODE"},
	{"3", "Scan a domain and an IP together", "DUAL"},
	{"4", "CDN-aware domain scan", "EDGE"},
	{"5", "View scan configuration", "INTEL"},
	{"6", "Exit", "SIGN OFF"},
}

const hintWidth = 8

// menuPanel renders the interactive console: framed options with recon tags.
func menuPanel(p palette) string {
	glyphs := activeGlyphs()
	dot := "·"
	if glyphs == asciiGlyphs {
		dot = "."
	}
	lines := []string{
		"  " + p.paint(frameEdge("php2SFScan :: v"+model.ToolVersion, "OPERATOR CONSOLE", consoleInner, glyphs, glyphs.tl, glyphs.tr), ansiNeon),
		"  " + panelRow(consoleRow{{"  [ session: local ]  [ scope: authorized ]  [ non-destructive ]", ansiMagenta}}, consoleInner, glyphs, p),
		"  " + panelRow(nil, consoleInner, glyphs, p),
	}
	for _, item := range menuItems {
		key := "[" + item.key + "]"
		prefix := "  " + key + " " + item.label
		hint := fmt.Sprintf("%-*s", hintWidth, item.hint)
		dots := consoleInner - utf8.RuneCountInString(prefix) - hintWidth - 3
		if dots < 3 {
			dots = 3
		}
		lines = append(lines, "  "+panelRow(consoleRow{
			{"  ", ""},
			{key, ansiNeon},
			{" " + item.label, ansiStrong},
			{strings.Repeat(dot, dots), ansiSteel},
			{" " + hint, ansiAmber},
		}, consoleInner, glyphs, p))
	}
	lines = append(lines, "  "+panelRow(nil, consoleInner, glyphs, p))
	footer := " [ ! ] LAB ONLY // authorized targets // NOT_DETECTED != SAFE "
	fill := consoleInner - utf8.RuneCountInString(footer)
	if fill < 0 {
		footer = footer[:consoleInner]
		fill = 0
	}
	lines = append(lines, "  "+p.paint(glyphs.bl+glyphs.h, ansiAmber)+p.paint(footer, ansiCrimson)+p.paint(strings.Repeat(glyphs.h, fill)+glyphs.br, ansiAmber))
	lines = append(lines, "")
	lines = append(lines, "  "+p.paint("tip: [5] shows the effective configuration "+dot+" [q] powers down the console", ansiSteel))
	return strings.Join(lines, "\n")
}

// consolePrompt is the interactive shell prompt used by the menu.
func consolePrompt(p palette) string {
	return "  " + p.paint("hunter@php2SFScan", ansiNeon) + p.paint(":~$", ansiSteel) + " "
}
