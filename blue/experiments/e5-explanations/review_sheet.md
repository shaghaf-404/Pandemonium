# E5 review sheet: do the explanations point at the right evidence?

30 alerts drawn at random from the test blocks (seed 411). For each, a reviewer marks whether the top features are a sensible reason to flag this flow (yes / partly / no). The plan's E5 metric is the share of yes.

1. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4930 (+3.97); dst_failed_60=1 (+0.90); src_flows_60=4930 (+0.65); src_dports_300=1 (+0.44); hist_flip=0 (+0.38)  
   Verdict: ____

2. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4889 (+3.93); dst_failed_60=1 (+0.90); src_flows_60=4889 (+0.63); src_dports_300=1 (+0.45); dst_srcs_60=5 (+0.37)  
   Verdict: ____

3. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4866 (+4.89); src_flows_60=4866 (+0.91); src_dports_300=1 (+0.44); dst_srcs_60=5 (+0.38); hist_flip=0 (+0.35)  
   Verdict: ____

4. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4907 (+3.95); dst_failed_60=1 (+0.92); src_flows_60=4907 (+0.66); dst_srcs_60=3 (+0.45); src_dports_300=1 (+0.43)  
   Verdict: ____

5. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4945 (+4.92); src_flows_60=4945 (+0.90); src_dports_300=1 (+0.44); dst_srcs_60=5 (+0.39); hist_flip=0 (+0.35)  
   Verdict: ____

6. **cic-friday**, truth: malicious (Portscan), score 0.9954: pair_flows_60=1282 (+3.68); state_REJ=1 (+1.40); src_failed_ratio_60=0.986 (+0.85); dst_failed_60=1265 (+0.81); src_flows_60=1282 (+0.60)  
   Verdict: ____

7. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4922 (+4.88); src_flows_60=4922 (+0.91); dst_srcs_60=3 (+0.44); src_dports_300=1 (+0.43); hist_flip=0 (+0.37)  
   Verdict: ____

8. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4919 (+4.89); src_flows_60=4919 (+0.90); dst_srcs_60=3 (+0.44); src_dports_300=1 (+0.43); hist_flip=0 (+0.35)  
   Verdict: ____

9. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4864 (+4.91); src_flows_60=4864 (+0.91); src_dports_300=1 (+0.44); dst_srcs_60=4 (+0.42); hist_flip=0 (+0.32)  
   Verdict: ____

10. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4897 (+3.93); dst_failed_60=1 (+0.90); src_flows_60=4897 (+0.63); src_dports_300=1 (+0.44); hist_flip=0 (+0.37)  
   Verdict: ____

11. **cic-friday**, truth: malicious (Portscan), score 0.97: dst_failed_60=10 (+2.11); pair_flows_60=21 (-1.91); src_failed_ratio_60=0.4286 (+1.75); pair_dports_60=5 (+1.19); src_bytes_out_60=0 (+0.79)  
   Verdict: ____

12. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4917 (+4.90); src_flows_60=4917 (+0.89); src_dports_300=1 (+0.43); dst_srcs_60=4 (+0.42); hist_flip=0 (+0.35)  
   Verdict: ____

13. **cic-friday**, truth: malicious (Portscan), score 0.9954: pair_flows_60=1124 (+3.67); state_REJ=1 (+1.40); src_failed_ratio_60=0.984 (+0.83); dst_failed_60=1107 (+0.82); src_flows_60=1124 (+0.59)  
   Verdict: ____

14. **cic-friday**, truth: malicious (DDoS), score 0.9953: pair_flows_60=4965 (+4.93); src_flows_60=4965 (+0.90); src_dports_300=1 (+0.43); dst_srcs_60=6 (+0.39); hist_flip=0 (+0.36)  
   Verdict: ____

15. **cic-friday**, truth: malicious (Portscan), score 0.9954: pair_flows_60=1209 (+3.68); state_REJ=1 (+1.40); src_failed_ratio_60=0.9851 (+0.85); dst_failed_60=1192 (+0.81); src_flows_60=1209 (+0.60)  
   Verdict: ____

16. **unsw-0122**, truth: malicious (Fuzzers: SMB), score 0.8701: pair_flows_60=24 (-1.58); src_dports_300=25 (+1.37); dst_failed_60=1 (+0.90); src_flows_300=172 (+0.84); dst_srcs_60=3 (+0.79)  
   Verdict: ____

17. **unsw-0122**, truth: malicious (Exploits: Browser), score 0.994: dst_failed_60=3 (+1.40); src_failed_ratio_60=0.6905 (+1.27); src_dports_300=20 (+1.19); dst_srcs_60=3 (+0.80); ua_len=63 (+0.72)  
   Verdict: ____

18. **unsw-0122**, truth: malicious (Reconnaissance: SunRPC Portmapper (TCP) UDP Service), score 0.9933: src_dports_300=21 (+1.27); src_failed_ratio_60=0.8261 (+1.12); dst_failed_60=1 (+1.00); dst_srcs_60=3 (+0.94); bytes_ratio=60 (+0.87)  
   Verdict: ____

19. **unsw-0122**, truth: malicious (Reconnaissance: SunRPC Portmapper (TCP) UDP Service), score 0.9912: src_failed_ratio_60=0.0317 (+1.77); bytes_ratio=60 (+1.22); src_dports_300=21 (+1.21); dst_srcs_60=2 (+0.93); pair_flows_60=4 (-0.82)  
   Verdict: ____

20. **unsw-0122**, truth: benign (benign), score 0.8206: pair_flows_60=37 (-1.62); dst_failed_60=38 (+1.49); src_failed_ratio_60=0.8478 (+1.21); src_dports_300=20 (+0.71); dst_flows_60=42 (+0.58)  
   Verdict: ____

21. **unsw-0122**, truth: benign (benign), score 0.8489: pair_flows_60=35 (-1.56); dst_failed_60=36 (+1.48); src_failed_ratio_60=0.8409 (+1.22); src_dports_300=21 (+0.68); dst_flows_60=40 (+0.65)  
   Verdict: ____

22. **unsw-0122**, truth: malicious (DoS: Browser), score 0.9935: src_dports_300=23 (+1.31); dst_failed_60=2 (+1.17); src_failed_ratio_60=0.8725 (+1.16); dst_srcs_60=3 (+0.96); ua_len=63 (+0.64)  
   Verdict: ____

23. **unsw-0122**, truth: malicious (Fuzzers: SMB), score 0.6073: pair_flows_60=23 (-1.80); src_dports_300=28 (+1.16); dst_failed_60=1 (+0.86); dst_srcs_60=3 (+0.78); src_bytes_out_60=1.49333e+06 (-0.77)  
   Verdict: ____

24. **unsw-0122**, truth: malicious (Fuzzers: FTP), score 0.5053: pair_flows_60=53 (-2.91); dst_failed_60=5 (+1.27); src_failed_ratio_60=0.0444 (+1.15); src_dports_300=29 (+0.75); dst_srcs_60=4 (+0.44)  
   Verdict: ____

25. **unsw-0122**, truth: malicious (Exploits: Clientside), score 0.986: pair_flows_60=27 (-1.38); dst_failed_60=1 (+1.34); ua_len=63 (+1.01); src_dports_300=19 (+0.97); dst_srcs_60=3 (+0.92)  
   Verdict: ____

26. **unsw-0122**, truth: malicious (Exploits: Miscellaneous Batch), score 0.984: src_failed_ratio_60=0.0741 (+2.55); src_dports_300=16 (+1.38); dst_srcs_60=3 (+0.99); pair_flows_60=1 (-0.92); hist_t=1 (+0.55)  
   Verdict: ____

27. **unsw-0122**, truth: benign (benign), score 0.8094: dst_failed_60=31 (+1.59); src_failed_ratio_60=0.7174 (+1.37); pair_flows_60=32 (-0.99); src_dports_300=20 (+0.79); bytes_ratio=48 (+0.61)  
   Verdict: ____

28. **unsw-0122**, truth: malicious (Fuzzers: HTTP), score 0.9738: src_failed_ratio_60=0.0476 (+1.19); src_dports_300=17 (+1.17); dst_srcs_60=4 (+0.82); dst_failed_60=2 (+0.71); pair_flows_60=4 (-0.47)  
   Verdict: ____

29. **unsw-0122**, truth: malicious (Fuzzers: RIP), score 0.9174: dst_failed_60=38 (+1.65); pair_flows_60=39 (-1.58); src_failed_ratio_60=0.78 (+0.97); src_flows_300=114 (+0.90); src_dports_300=22 (+0.90)  
   Verdict: ____

30. **unsw-0122**, truth: benign (benign), score 0.8579: pair_flows_60=30 (-1.79); dst_failed_60=2 (+1.22); src_dports_300=21 (+1.03); src_failed_ratio_60=0.0319 (+0.96); dst_srcs_60=4 (+0.54)  
   Verdict: ____
