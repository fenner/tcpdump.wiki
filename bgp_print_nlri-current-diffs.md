Diffs fall into 3 buckets:

1. Ordering of case statements. The code is the same, but the case is somewhere else in the list.  This just makes it hard to compare code directly (e.g., to see if the two sections parse the same NLRI the same way), but results in correct parsing.
2. Missed case.  The `AFNUM_INET<<8 | SAFNUM_RT_ROUTING_INFO` case was not added to the MP_UNREACH_NLRI code.
3. Unhandled AFI/SAFI.  The diff here is a bit weird:
~~~diff
--- mp-reach-nlri       2019-04-18 07:49:21.500057100 -0700
+++ mp-unreach-nlri     2019-04-18 07:58:19.554676462 -0700
@@ -143,10 +137,10 @@
                     ND_PRINT("\n\t      %s", buf);
                 break;
             default:
-                ND_TCHECK_LEN(tptr, tlen);
-                ND_PRINT("\n\t    no AFI %u / SAFI %u decoder", af, safi);
+                ND_TCHECK_LEN(tptr - 3, tlen);
+                ND_PRINT("no AFI %u / SAFI %u decoder", af, safi);
                 if (ndo->ndo_vflag <= 1)
-                    print_unknown_data(ndo, tptr, "\n\t    ", tlen);
+                    print_unknown_data(ndo, tptr-3, "\n\t    ", tlen);
                 advance = 0;
                 tptr = pptr + len;
                 break;
~~~

The lack of space before "no AFI ..." is what actually brought my attention to this case.  But the fact that the unreach case uses tptr-3 and the reach case uses tptr is clearly wrong.  (Which one's right?...)
