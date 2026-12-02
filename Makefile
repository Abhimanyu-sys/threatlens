.PHONY: test demo clean
test:
	python -m unittest discover -s tests -v
demo:
	python -m threatlens demo
clean:
	rm -rf demo_output *.db __pycache__ */__pycache__
