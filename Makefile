.PHONY: test lint

test:
	php tests/run.php

lint:
	find . -name '*.php' -print0 | xargs -0 -n1 php -l
