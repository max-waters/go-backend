package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/max-waters/go-backend/app/api"
	"github.com/max-waters/go-backend/app/db"
	"github.com/max-waters/go-backend/app/service"
	"github.com/max-waters/go-backend/app/util"
	"gopkg.in/yaml.v2"
)

type AppConfig struct {
	Api *api.Config  `yaml:"api"`
	Db  *db.DbConfig `yaml:"db"`
}

func main() {
	// load config
	config, err := LoadConfig()
	if err != nil {
		fmt.Printf("Config error: %s\n", err.Error())
		os.Exit(1)
	}

	// init
	apiLayer, err := InitApp(config)
	if err != nil {
		fmt.Printf("Initialisation error: %s\n", err.Error())
		os.Exit(1)
	}

	// create context that is cancelled on shutdown signal
	ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	// start
	if err := apiLayer.Start(ctx); err != nil {
		slog.Error("Application exited with error", "err", err.Error())
		os.Exit(1)
	}
}

func LoadConfig() (*AppConfig, error) {
	configFile := flag.String("config", "", "path to application config")
	flag.Parse()

	if configFile == nil || *configFile == "" {
		return nil, fmt.Errorf("no config file specified")
	}

	configBytes, err := os.ReadFile(*configFile)
	if err != nil {
		return nil, fmt.Errorf("error reading config file %s: %w", *configFile, err)
	}
	config := &AppConfig{}
	if err := yaml.Unmarshal(configBytes, config); err != nil {
		return nil, fmt.Errorf("error unmarshaling config from file %s: %w", *configFile, err)
	}
	return config, nil
}

func InitApp(config *AppConfig) (*api.RestApi, error) {
	dbConn, err := db.NewSQLiteDb(config.Db)
	if err != nil {
		return nil, fmt.Errorf("error initialising database: %w", err)
	}

	svc, err := service.NewService(dbConn, &util.NoOpNotifier{})
	if err != nil {
		return nil, fmt.Errorf("error initialising service: %w", err)
	}

	restApi, err := api.NewRestApi(config.Api, svc)
	if err != nil {
		return nil, fmt.Errorf("error initialising rest api layer: %w", err)
	}

	return restApi, nil
}
