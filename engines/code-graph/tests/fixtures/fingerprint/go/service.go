package service

import (
	"fmt"
	str "strings"
)

type Server struct {
	name string
}

type Handler interface {
	Handle(input string) string
}

func New(name string) *Server {
	return &Server{name: name}
}

func (s *Server) Handle(input string) string {
	return str.ToUpper(fmt.Sprint(s.name, input))
}

func run() {
	srv := New("x")
	srv.Handle("y")
	helper()
}

func helper() {}
