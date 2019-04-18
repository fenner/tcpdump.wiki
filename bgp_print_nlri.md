While working on tests to upstream some Arista bgp NLRI decoders, I noticed that `MP_REACH_NLRI` and `MP_UNREACH_NLRI` each have their own set of NLRI decoders.  Since these are the same data types, this is just asking for them to get out of sync.  And, in fact, they are out of sync.

The steps for this project:
1. Refactor the code
2. Add tests to increase code coverage of printers
3. Run tests on old and refactored code