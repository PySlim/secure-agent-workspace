package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"example.com/secure-executor/internal/awstf"
)

// tfFiles lee el código de Terraform de un directorio: *.tf, *.tfvars y los datos que usa (.tftpl, .tpl, .json, .yaml);
// se omiten .terraform/, archivos ocultos, el estado local y el archivo de bloqueo (el contenedor de ejecución usa su espejo
// de proveedores). Nunca sigue enlaces simbólicos.
func tfFiles(dir string) (map[string]string, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(root)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%s no es un directorio", dir)
	}
	files := map[string]string{}
	total := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		name := d.Name()
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || strings.Contains(name, ".tfstate") || !d.Type().IsRegular() {
			return nil
		}
		switch path.Ext(name) {
		case ".tf", ".tfvars", ".tftpl", ".tpl", ".json", ".yaml", ".yml":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		total += len(b)
		if total > awstf.MaxBytes {
			return fmt.Errorf("el directorio supera %d KiB de código", awstf.MaxBytes>>10)
		}
		files[rel] = string(b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no se encontró código de Terraform (*.tf) en " + dir)
	}
	return files, nil
}

func awsTF(a []string) {
	if len(a) == 0 || a[0] != "prepare" {
		awsUsage()
	}
	opts := map[string]string{}
	for i := 1; i < len(a); i++ {
		name, val, eq := strings.Cut(strings.TrimPrefix(a[i], "--"), "=")
		if !strings.HasPrefix(a[i], "--") || (name != "connection" && name != "dir" && name != "name") {
			awsUsageMsg("uso: secure-exec aws tf prepare --connection ALIAS --dir DIRECTORIO --name NOMBRE")
		}
		if !eq {
			if i+1 >= len(a) {
				awsUsageMsg("falta el valor de --" + name)
			}
			i++
			val = a[i]
		}
		opts[name] = val
	}
	alias := requireConnection(opts["connection"])
	if opts["dir"] == "" || opts["name"] == "" {
		awsUsageMsg("indique --dir DIRECTORIO (el código de Terraform) y --name NOMBRE (p. ej. colas-qa)")
	}
	files, err := tfFiles(opts["dir"])
	if err != nil {
		fatal(err)
	}
	ch := awstf.Change{Name: opts["name"], Files: files}
	if err := ch.Validate(); err != nil { // el servidor lo vuelve a comprobar; aquí solo se avisa antes
		fatal(fmt.Errorf("el cambio no se admite: %v", err))
	}
	b, e := api("POST", "/v1/connections/"+alias+"/aws/tf", ch)
	if e != nil {
		fatal(e)
	}
	if jsonOut {
		fmt.Println(string(b))
		return
	}
	printChange(b, false)
	fmt.Fprintf(os.Stderr, "\nCambio de Terraform PENDIENTE (%d archivos). No se ha ejecutado nada: un operador verá el plan y, si lo aprueba, lo aplicará.\nEstado: secure-exec aws change status OPID\n", len(files))
}
