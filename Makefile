.PHONY: help db sqlite test-db test keys debug
.DEFAULT_GOAL := help

DATABASE_FILE=./data/database.db
TEST_DATABASE_FILE=./data/test.db

help: ## Print this help message
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

db: ## Initialise the database
	-rm $(DATABASE_FILE)
	-mkdir data
	sqlite3 $(DATABASE_FILE) -bail < ./database/schema.sql
	sqlite3 $(DATABASE_FILE) -bail < ./database/seed-data.sql

sqlite: ## Log in to sqlite db
	sqlite3 $(DATABASE_FILE)

test-db: 
	-rm $(TEST_DATABASE_FILE)
	-mkdir data
	sqlite3 $(TEST_DATABASE_FILE) -bail < ./database/schema.sql
	sqlite3 $(TEST_DATABASE_FILE) -bail < ./database/seed-data.sql

test: test-db ## Test all packages
	go test ./...

keys: ## Make RSA keys
	openssl genrsa -out ./config/app.rsa
	openssl rsa -in ./config/app.rsa -pubout > ./config/app.rsa.pub

debug: 
	go run ./app/main.go -config ./config/debug.yaml
