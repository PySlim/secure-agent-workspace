package server

import "example.com/secure-executor/internal/brevoconn"

// hashHTML: los tests de v0.2.0 usan este nombre; la implementación vive ahora en el adaptador.
func hashHTML(s string) string { return brevoconn.HashHTML(s) }

// maxHTML: tamaño máximo de HTML (tests de v0.2.0).
const maxHTML = brevoconn.MaxHTML
