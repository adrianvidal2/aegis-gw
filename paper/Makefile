TARGETS = aegis_gw_ieee aegis_gw_ieee_es

.PHONY: all clean

all: $(addsuffix .pdf,$(TARGETS))

%.pdf: %.tex references.bib IEEEtran.cls IEEEtran.bst
	pdflatex -interaction=nonstopmode $<
	bibtex $*
	pdflatex -interaction=nonstopmode $<
	pdflatex -interaction=nonstopmode $<

clean:
	rm -f $(foreach t,$(TARGETS),$(t).aux $(t).bbl $(t).blg $(t).log $(t).out $(t).toc)
