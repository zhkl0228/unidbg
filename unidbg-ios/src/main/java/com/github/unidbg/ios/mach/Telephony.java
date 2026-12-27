package com.github.unidbg.ios.mach;

/**
 * The SIM of the phone and its network, as CommCenter tells of them to the libraries of a firmware. The values are those of the
 * stand-in of CoreTelephony, and can be set before they are asked for.
 */
public final class Telephony {

    private String carrierName = "中国联通";
    private String mobileCountryCode = "460";
    private String mobileNetworkCode = "01";
    private String isoCountryCode = "cn";
    private boolean allowsVoip = true;
    private String radioAccessTechnology = "CTRadioAccessTechnologyLTE";
    private String iccid = "88888888888888888888";
    private String firmwareVersion = "10.80.02";

    public String getCarrierName() {
        return carrierName;
    }

    public void setCarrierName(String carrierName) {
        this.carrierName = carrierName;
    }

    public String getMobileCountryCode() {
        return mobileCountryCode;
    }

    public void setMobileCountryCode(String mobileCountryCode) {
        this.mobileCountryCode = mobileCountryCode;
    }

    public String getMobileNetworkCode() {
        return mobileNetworkCode;
    }

    public void setMobileNetworkCode(String mobileNetworkCode) {
        this.mobileNetworkCode = mobileNetworkCode;
    }

    public String getIsoCountryCode() {
        return isoCountryCode;
    }

    public void setIsoCountryCode(String isoCountryCode) {
        this.isoCountryCode = isoCountryCode;
    }

    public boolean isAllowsVoip() {
        return allowsVoip;
    }

    public void setAllowsVoip(boolean allowsVoip) {
        this.allowsVoip = allowsVoip;
    }

    public String getRadioAccessTechnology() {
        return radioAccessTechnology;
    }

    /**
     * @param radioAccessTechnology a constant of CoreTelephony, null for no connection
     */
    public void setRadioAccessTechnology(String radioAccessTechnology) {
        this.radioAccessTechnology = radioAccessTechnology;
    }

    public String getIccid() {
        return iccid;
    }

    public void setIccid(String iccid) {
        this.iccid = iccid;
    }

    public String getFirmwareVersion() {
        return firmwareVersion;
    }

    /**
     * @param firmwareVersion of the baseband
     */
    public void setFirmwareVersion(String firmwareVersion) {
        this.firmwareVersion = firmwareVersion;
    }

}
