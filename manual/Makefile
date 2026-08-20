#  Both manuals.
#
#  Run twice per document: the first pass writes the table of contents, the
#  second typesets it.  A single pass produces a PDF with an empty or stale
#  contents page and no error, which is the kind of wrong that ships.

GUIDES := AdministratorsGuide UsersGuide

.PHONY: all clean
all: $(addsuffix .pdf,$(GUIDES))

%.pdf:
	cd $* && pdflatex -interaction=nonstopmode $*.tex >/dev/null
	cd $* && pdflatex -interaction=nonstopmode $*.tex >/dev/null
	@echo "  $*/$*.pdf"

clean:
	rm -f */*.aux */*.log */*.out */*.toc
