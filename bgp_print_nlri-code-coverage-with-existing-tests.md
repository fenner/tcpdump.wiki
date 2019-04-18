~~~
        -: 1541:static int
      483: 1542:bgp_mp_af_print(netdissect_options *ndo,
        -: 1543:	        const u_char *tptr, u_int tlen,
        -: 1544:		uint16_t *afp, uint8_t *safip)
        -: 1545:{
        -: 1546:	uint16_t af;
        -: 1547:	uint8_t safi;
        -: 1548:
      483: 1549:        af = GET_BE_U_2(tptr);
      483: 1550:	*afp = af;
      483: 1551:        safi = GET_U_1(tptr + 2);
      483: 1552:	*safip = safi;
        -: 1553:
      483: 1554:        ND_PRINT("\n\t    AFI: %s (%u), %sSAFI: %s (%u)",
        -: 1555:                  tok2str(af_values, "Unknown AFI", af),
        -: 1556:                  af,
        -: 1557:                  (safi>128) ? "vendor specific " : "", /* 128 is meanwhile wellknown */
        -: 1558:                  tok2str(bgp_safi_values, "Unknown SAFI", safi),
        -: 1559:                  safi);
        -: 1560:
      483: 1561:        switch(af<<8 | safi) {
        -: 1562:        case (AFNUM_INET<<8 | SAFNUM_UNICAST):
        -: 1563:        case (AFNUM_INET<<8 | SAFNUM_MULTICAST):
        -: 1564:        case (AFNUM_INET<<8 | SAFNUM_UNIMULTICAST):
        -: 1565:        case (AFNUM_INET<<8 | SAFNUM_LABUNICAST):
        -: 1566:        case (AFNUM_INET<<8 | SAFNUM_RT_ROUTING_INFO):
        -: 1567:        case (AFNUM_INET<<8 | SAFNUM_VPNUNICAST):
        -: 1568:        case (AFNUM_INET<<8 | SAFNUM_VPNMULTICAST):
        -: 1569:        case (AFNUM_INET<<8 | SAFNUM_VPNUNIMULTICAST):
        -: 1570:        case (AFNUM_INET<<8 | SAFNUM_MULTICAST_VPN):
        -: 1571:        case (AFNUM_INET<<8 | SAFNUM_MDT):
        -: 1572:        case (AFNUM_INET6<<8 | SAFNUM_UNICAST):
        -: 1573:        case (AFNUM_INET6<<8 | SAFNUM_MULTICAST):
        -: 1574:        case (AFNUM_INET6<<8 | SAFNUM_UNIMULTICAST):
        -: 1575:        case (AFNUM_INET6<<8 | SAFNUM_LABUNICAST):
        -: 1576:        case (AFNUM_INET6<<8 | SAFNUM_VPNUNICAST):
        -: 1577:        case (AFNUM_INET6<<8 | SAFNUM_VPNMULTICAST):
        -: 1578:        case (AFNUM_INET6<<8 | SAFNUM_VPNUNIMULTICAST):
        -: 1579:        case (AFNUM_NSAP<<8 | SAFNUM_UNICAST):
        -: 1580:        case (AFNUM_NSAP<<8 | SAFNUM_MULTICAST):
        -: 1581:        case (AFNUM_NSAP<<8 | SAFNUM_UNIMULTICAST):
        -: 1582:        case (AFNUM_NSAP<<8 | SAFNUM_VPNUNICAST):
        -: 1583:        case (AFNUM_NSAP<<8 | SAFNUM_VPNMULTICAST):
        -: 1584:        case (AFNUM_NSAP<<8 | SAFNUM_VPNUNIMULTICAST):
        -: 1585:        case (AFNUM_L2VPN<<8 | SAFNUM_VPNUNICAST):
        -: 1586:        case (AFNUM_L2VPN<<8 | SAFNUM_VPNMULTICAST):
        -: 1587:        case (AFNUM_L2VPN<<8 | SAFNUM_VPNUNIMULTICAST):
        -: 1588:        case (AFNUM_VPLS<<8 | SAFNUM_VPLS):
      481: 1589:            break;
        -: 1590:        default:
        2: 1591:            ND_TCHECK_LEN(tptr, tlen);
        2: 1592:            ND_PRINT("\n\t    no AFI %u / SAFI %u decoder", af, safi);
        2: 1593:            if (ndo->ndo_vflag <= 1)
    #####: 1594:                print_unknown_data(ndo, tptr, "\n\t    ", tlen);
        2: 1595:            return -1;
        -: 1596:        }
      481: 1597:	return 0;
        -: 1598:trunc:
    #####: 1599:	return -2;
        -: 1600:}
        -: 1601:
        -: 1602:static int
     1696: 1603:bgp_nlri_print(netdissect_options *ndo, uint16_t af, uint8_t safi,
        -: 1604:	       const u_char *tptr, u_int len,
        -: 1605:	       char *buf, size_t buflen,
        -: 1606:	       int add_path4, int add_path6)
        -: 1607:{
        -: 1608:	int advance;
     1696: 1609:	u_int path_id = 0;
        -: 1610:
     1696: 1611:	switch (af<<8 | safi) {
        -: 1612:            case (AFNUM_INET<<8 | SAFNUM_UNICAST):
        -: 1613:            case (AFNUM_INET<<8 | SAFNUM_MULTICAST):
        -: 1614:            case (AFNUM_INET<<8 | SAFNUM_UNIMULTICAST):
        4: 1615:                if (add_path4) {
        4: 1616:                    path_id = GET_BE_U_4(tptr);
        4: 1617:                    tptr += 4;
        -: 1618:                }
        4: 1619:                advance = decode_prefix4(ndo, tptr, len, buf, buflen);
        4: 1620:                if (advance == -1)
    #####: 1621:                    ND_PRINT("\n\t    (illegal prefix length)");
        4: 1622:                else if (advance == -2)
    #####: 1623:                    goto trunc;
        4: 1624:                else if (advance == -3)
    #####: 1625:                    break; /* bytes left, but not enough */
        -: 1626:                else
        4: 1627:                    ND_PRINT("\n\t      %s", buf);
        4: 1628:                if (add_path4) {
        4: 1629:                    ND_PRINT("   Path Id: %u", path_id);
        4: 1630:		    advance += 4;
        -: 1631:                }
        4: 1632:                break;
        -: 1633:            case (AFNUM_INET<<8 | SAFNUM_LABUNICAST):
        1: 1634:                advance = decode_labeled_prefix4(ndo, tptr, len, buf, buflen);
        1: 1635:                if (advance == -1)
    #####: 1636:                    ND_PRINT("\n\t    (illegal prefix length)");
        1: 1637:                else if (advance == -2)
    #####: 1638:                    goto trunc;
        1: 1639:                else if (advance == -3)
    #####: 1640:                    break; /* bytes left, but not enough */
        -: 1641:                else
        1: 1642:                    ND_PRINT("\n\t      %s", buf);
        1: 1643:                break;
        -: 1644:            case (AFNUM_INET<<8 | SAFNUM_VPNUNICAST):
        -: 1645:            case (AFNUM_INET<<8 | SAFNUM_VPNMULTICAST):
        -: 1646:            case (AFNUM_INET<<8 | SAFNUM_VPNUNIMULTICAST):
     1684: 1647:                advance = decode_labeled_vpn_prefix4(ndo, tptr, buf, buflen);
     1684: 1648:                if (advance == -1)
        2: 1649:                    ND_PRINT("\n\t    (illegal prefix length)");
     1682: 1650:                else if (advance == -2)
    #####: 1651:                    goto trunc;
        -: 1652:                else
     1682: 1653:                    ND_PRINT("\n\t      %s", buf);
     1684: 1654:                break;
        -: 1655:            case (AFNUM_INET<<8 | SAFNUM_RT_ROUTING_INFO):
    #####: 1656:                advance = decode_rt_routing_info(ndo, tptr);
    #####: 1657:                if (advance == -2)
    #####: 1658:                    goto trunc;
    #####: 1659:                break;
        -: 1660:            case (AFNUM_INET<<8 | SAFNUM_MULTICAST_VPN): /* fall through */
        -: 1661:            case (AFNUM_INET6<<8 | SAFNUM_MULTICAST_VPN):
        2: 1662:                advance = decode_multicast_vpn(ndo, tptr, buf, buflen);
        2: 1663:                if (advance == -1)
    #####: 1664:                    ND_PRINT("\n\t    (illegal prefix length)");
        2: 1665:                else if (advance == -2)
    #####: 1666:                    goto trunc;
        -: 1667:                else
        2: 1668:                    ND_PRINT("\n\t      %s", buf);
        2: 1669:                break;
        -: 1670:
        -: 1671:            case (AFNUM_INET<<8 | SAFNUM_MDT):
    #####: 1672:                advance = decode_mdt_vpn_nlri(ndo, tptr, buf, buflen);
    #####: 1673:                if (advance == -1)
    #####: 1674:                    ND_PRINT("\n\t    (illegal prefix length)");
    #####: 1675:                else if (advance == -2)
    #####: 1676:                    goto trunc;
        -: 1677:                else
    #####: 1678:                    ND_PRINT("\n\t      %s", buf);
    #####: 1679:                break;
        -: 1680:            case (AFNUM_INET6<<8 | SAFNUM_UNICAST):
        -: 1681:            case (AFNUM_INET6<<8 | SAFNUM_MULTICAST):
        -: 1682:            case (AFNUM_INET6<<8 | SAFNUM_UNIMULTICAST):
        5: 1683:                if (add_path6) {
        4: 1684:                    path_id = GET_BE_U_4(tptr);
        4: 1685:                    tptr += 4;
        -: 1686:                }
        5: 1687:                advance = decode_prefix6(ndo, tptr, len, buf, buflen);
        5: 1688:                if (advance == -1)
    #####: 1689:                    ND_PRINT("\n\t    (illegal prefix length)");
        5: 1690:                else if (advance == -2)
    #####: 1691:                    goto trunc;
        5: 1692:                else if (advance == -3)
    #####: 1693:                    break; /* bytes left, but not enough */
        -: 1694:                else
        5: 1695:                    ND_PRINT("\n\t      %s", buf);
        5: 1696:                if (add_path6) {
        4: 1697:                    ND_PRINT("   Path Id: %u", path_id);
        4: 1698:		    advance += 4;
        -: 1699:                }
        5: 1700:                break;
        -: 1701:            case (AFNUM_INET6<<8 | SAFNUM_LABUNICAST):
    #####: 1702:                advance = decode_labeled_prefix6(ndo, tptr, len, buf, buflen);
    #####: 1703:                if (advance == -1)
    #####: 1704:                    ND_PRINT("\n\t    (illegal prefix length)");
    #####: 1705:                else if (advance == -2)
    #####: 1706:                    goto trunc;
    #####: 1707:                else if (advance == -3)
    #####: 1708:                    break; /* bytes left, but not enough */
        -: 1709:                else
    #####: 1710:                    ND_PRINT("\n\t      %s", buf);
    #####: 1711:                break;
        -: 1712:            case (AFNUM_INET6<<8 | SAFNUM_VPNUNICAST):
        -: 1713:            case (AFNUM_INET6<<8 | SAFNUM_VPNMULTICAST):
        -: 1714:            case (AFNUM_INET6<<8 | SAFNUM_VPNUNIMULTICAST):
    #####: 1715:                advance = decode_labeled_vpn_prefix6(ndo, tptr, buf, buflen);
    #####: 1716:                if (advance == -1)
    #####: 1717:                    ND_PRINT("\n\t    (illegal prefix length)");
    #####: 1718:                else if (advance == -2)
    #####: 1719:                    goto trunc;
        -: 1720:                else
    #####: 1721:                    ND_PRINT("\n\t      %s", buf);
    #####: 1722:                break;
        -: 1723:            case (AFNUM_VPLS<<8 | SAFNUM_VPLS):
        -: 1724:            case (AFNUM_L2VPN<<8 | SAFNUM_VPNUNICAST):
        -: 1725:            case (AFNUM_L2VPN<<8 | SAFNUM_VPNMULTICAST):
        -: 1726:            case (AFNUM_L2VPN<<8 | SAFNUM_VPNUNIMULTICAST):
    #####: 1727:                advance = decode_labeled_vpn_l2(ndo, tptr, buf, buflen);
    #####: 1728:                if (advance == -1)
    #####: 1729:                    ND_PRINT("\n\t    (illegal length)");
    #####: 1730:                else if (advance == -2)
    #####: 1731:                    goto trunc;
        -: 1732:                else
    #####: 1733:                    ND_PRINT("\n\t      %s", buf);
    #####: 1734:                break;
        -: 1735:            case (AFNUM_NSAP<<8 | SAFNUM_UNICAST):
        -: 1736:            case (AFNUM_NSAP<<8 | SAFNUM_MULTICAST):
        -: 1737:            case (AFNUM_NSAP<<8 | SAFNUM_UNIMULTICAST):
    #####: 1738:                advance = decode_clnp_prefix(ndo, tptr, buf, buflen);
    #####: 1739:                if (advance == -1)
    #####: 1740:                    ND_PRINT("\n\t    (illegal prefix length)");
    #####: 1741:                else if (advance == -2)
    #####: 1742:                    goto trunc;
        -: 1743:                else
    #####: 1744:                    ND_PRINT("\n\t      %s", buf);
    #####: 1745:                break;
        -: 1746:            case (AFNUM_NSAP<<8 | SAFNUM_VPNUNICAST):
        -: 1747:            case (AFNUM_NSAP<<8 | SAFNUM_VPNMULTICAST):
        -: 1748:            case (AFNUM_NSAP<<8 | SAFNUM_VPNUNIMULTICAST):
    #####: 1749:                advance = decode_labeled_vpn_clnp_prefix(ndo, tptr, buf, buflen);
    #####: 1750:                if (advance == -1)
    #####: 1751:                    ND_PRINT("\n\t    (illegal prefix length)");
    #####: 1752:                else if (advance == -2)
    #####: 1753:                    goto trunc;
        -: 1754:                else
    #####: 1755:                    ND_PRINT("\n\t      %s", buf);
    #####: 1756:                break;
        -: 1757:            default:
        -: 1758:		/*
        -: 1759:		 * This should not happen, we should have been protected
        -: 1760:		 * by bgp_mp_af_print()'s return value.
        -: 1761:		 */
    #####: 1762:                ND_PRINT("\n\t    ERROR: no AFI %u / SAFI %u decoder", af, safi);
    #####: 1763:                advance = -4;
    #####: 1764:                break;
        -: 1765:	}
     1696: 1766:	return advance;
        -: 1767:trunc:	/* we rely on the caller to recognize -2 return value */
    #####: 1768:	return -2;
        -: 1769:}
~~~