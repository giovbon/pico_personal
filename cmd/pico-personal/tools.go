package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/giovbon/pico_personal/internal/notetools"
	"github.com/giovbon/pico_personal/internal/storage"
)

func runNoteTool(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("expected one tool name")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	db, err := storage.Open(ctx, defaultDatabasePath())
	if err != nil {
		return errors.New("banco de notas indisponível")
	}
	defer db.Close()
	status, err := db.Status(ctx)
	if err != nil || !status.Initialized {
		return errors.New("banco de notas não inicializado")
	}
	result, err := notetools.Run(ctx, db, args[0], os.Getenv)
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("tempo de consulta excedido")
		}
		return errors.New("ferramenta indisponível, parâmetros inválidos ou acesso negado")
	}
	_, err = fmt.Fprintln(os.Stdout, result)
	return err
}
