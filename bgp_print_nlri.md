While working on tests to upstream some Arista bgp NLRI decoders, I noticed that `MP_REACH_NLRI` and `MP_UNREACH_NLRI` each have their own set of NLRI decoders.  Since these are the same data types, this is just asking for them to get out of sync.  And, in fact, they are out of sync; the `AFNUM_INET<<8 | SAFNUM_RT_ROUTING_INFO` case has no withdrawal handling.

The steps for this project:
1. Refactor the code
   1. NLRI printing
   2. Error handling (turns out the `MP_REACH_NLRI` default case was dead code, and wrong, but doesn't matter tat it's wrong since it's dead)
2. Add tests to increase code coverage of printers
   1. [Current coverage with existing tests](bgp_print_nlri-code-coverage-with-existing-tests)
3. Run tests on old and refactored code