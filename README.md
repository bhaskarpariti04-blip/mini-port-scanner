# mini-port-scanner

<group name="local,">
  <!-- Detect 5 failed SSH auth attempts from same srcip within 300 seconds -->
  <rule id="100100" level="10" frequency="5" timeframe="300" overwrite="yes">
    <if_matched_sid>5716</if_matched_sid>
    <same_srcip/>
    <description>SSH brute-force: 5 failed authentication attempts from same IP in 5 minutes</description>
    <mitre>
      <id>T1110</id>
      <tactic>credential-access</tactic>
    </mitre>
  </rule>

  <!-- Optional: detect successful login after failed attempts (credential stuffing) -->
  <rule id="100101" level="12" frequency="1" timeframe="600" overwrite="yes">
    <if_matched_sid>5716</if_matched_sid>
    <if_matched_sid>5712</if_matched_sid>
    <same_srcip/>
    <description>Suspicious: failed SSH attempts followed by successful login from same IP</description>
  </rule>
</group>
