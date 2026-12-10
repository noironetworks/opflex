/*
 * Test suite for class AccessFlowManager
 *
 * Copyright (c) 2016 Cisco Systems, Inc. and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 */

#include <opflexagent/test/ModbFixture.h>
#include <opflexagent/test/BaseFixture.h>
#include <opflexagent/LearningBridgeSource.h>
#include "FlowManagerFixture.h"
#include "AccessFlowManager.h"
#include "CtZoneManager.h"
#include "FlowConstants.h"
#include "FlowUtils.h"
#include "ovs-shim.h"
#include "ovs-ofputil.h"

#include <opflex/modb/Mutator.h>
#include <modelgbp/gbp/SecGroup.hpp>

#include <memory>
#include <vector>
#include <algorithm>
#include <chrono>
#include <functional>
#include <future>
#include <sstream>

BOOST_AUTO_TEST_SUITE(AccessFlowManager_test)

using std::vector;
using std::string;
using std::shared_ptr;
using std::thread;
using boost::asio::io_service;
using opflex::modb::URI;
using namespace opflexagent;
using namespace modelgbp::gbp;
using modelgbp::gbpe::L24Classifier;
using opflex::modb::Mutator;

class AccessFlowManagerFixture : public FlowManagerFixture {
public:
    AccessFlowManagerFixture()
        : accessFlowManager(agent, switchManager, idGen, ctZoneManager){
        expTables.resize(AccessFlowManager::NUM_FLOW_TABLES);
        switchManager.registerStateHandler(&accessFlowManager);
        idGen.initNamespace("l24classifierRule");
        start();
        accessFlowManager.enableConnTrack();
        accessFlowManager.start();
    }
    virtual ~AccessFlowManagerFixture() {
        accessFlowManager.stop();
        stop();
    }

    /** Initialize static entries */
    void initExpStatic();

    /** Initialize endpoint-scoped flow entries */
    void initExpEp(shared_ptr<Endpoint>& ep);

    /** Initialize security group flow entries */
    uint16_t initExpSecGrp1(uint32_t setId, int remoteAddress);
    uint16_t initExpSecGrp2(uint32_t setId);
    void initExpSecGrpSet1();
    void initExpSecGrpSet12(bool second = true, int remoteAddress = 0);
    uint16_t initExpSecGrp3(int remoteAddress);
    void initExpSecGrp4(std::vector<std::pair<std::string,uint16_t>>& namedAddressSet);
    void initExpSecGrp5(std::vector<std::pair<std::string,uint16_t>>& namedAddressSet);
    void initExpSecGrp6();

    /** Initialize system security group flow entries */
    void initExpSysSecGrpSet1();

    /** Initialize dscp flow entries */
    void addDscpFlows(shared_ptr<Endpoint>& ep);

    AccessFlowManager accessFlowManager;

    shared_ptr<SecGroup> secGrp1;
    shared_ptr<SecGroup> secGrp2;
    shared_ptr<SecGroup> secGrp3;
    shared_ptr<SecGroup> sysSecGrp1;

    shared_ptr<L24Classifier> classifier100,classifier101;

    shared_ptr<modelgbp::policy::Space> pSpace;
    shared_ptr<modelgbp::qos::Requirement> reqCfg;
    shared_ptr<modelgbp::qos::DscpMarking> dscpCfg;

    /* Initialize dhcp flow entries */
    void initExpDhcpEp(shared_ptr<Endpoint>& ep);

    /* Initialize learning bridge entries */
    void initExpLearningBridge();
};

BOOST_FIXTURE_TEST_CASE(endpoint, AccessFlowManagerFixture) {
    setConnected();

    ep0.reset(new Endpoint("0-0-0-0"));
    ep0->setAccessInterface("ep0-access");
    ep0->setAccessUplinkInterface("ep0-uplink");
    portmapper.setPort(ep0->getAccessInterface().get(), 42);
    portmapper.setPort(ep0->getAccessUplinkInterface().get(), 24);
    portmapper.setPort(42, ep0->getAccessInterface().get());
    portmapper.setPort(24, ep0->getAccessUplinkInterface().get());
    epSrc.updateEndpoint(*ep0);

    initExpStatic();
    initExpEp(ep0);
    WAIT_FOR_TABLES("create", 500);

    ep1.reset(new Endpoint("0-0-0-1"));
    ep1->setAccessInterface("ep1-access");
    portmapper.setPort(ep1->getAccessInterface().get(), 17);
    portmapper.setPort(17, ep1->getAccessInterface().get());
    epSrc.updateEndpoint(*ep1);
    epSrc.removeEndpoint(ep0->getUUID());

    clearExpFlowTables();
    initExpStatic();
    WAIT_FOR_TABLES("remove", 500);

    ep1->setAccessUplinkInterface("ep1-uplink");
    portmapper.setPort(ep1->getAccessUplinkInterface().get(), 18);
    portmapper.setPort(18, ep1->getAccessUplinkInterface().get());
    epSrc.updateEndpoint(*ep1);

    clearExpFlowTables();
    initExpStatic();
    initExpEp(ep1);
    WAIT_FOR_TABLES("uplink-added", 500);

    ep2.reset(new Endpoint("0-0-0-2"));
    ep2->setAccessInterface("ep2-access");
    ep2->setAccessUplinkInterface("ep2-uplink");
    epSrc.updateEndpoint(*ep2);
    epSrc.updateEndpoint(*ep0);
    epSrc.removeEndpoint(ep1->getUUID());

    clearExpFlowTables();
    initExpStatic();
    initExpEp(ep0);
    WAIT_FOR_TABLES("missing-portmap", 500);

    portmapper.setPort(ep1->getAccessInterface().get(), 91);
    portmapper.setPort(ep1->getAccessUplinkInterface().get(), 92);
    portmapper.setPort(91, ep1->getAccessInterface().get());
    portmapper.setPort(92, ep1->getAccessUplinkInterface().get());
    accessFlowManager.portStatusUpdate("ep2-access", 91, false);

    clearExpFlowTables();
    initExpStatic();
    initExpEp(ep0);
    initExpEp(ep2);
    WAIT_FOR_TABLES("portmap-added", 500);

    ep0->setAccessIfaceVlan(223);
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();
    initExpEp(ep0);
    initExpEp(ep2);
    WAIT_FOR_TABLES("access-vlan-added", 500);

    Endpoint::DHCPv4Config v4;
    Endpoint::DHCPv6Config v6;
    ep0->setAccessIfaceVlan(223);
    ep0->setDHCPv4Config(v4);
    ep0->setDHCPv6Config(v6);
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();
    initExpDhcpEp(ep0);
    WAIT_FOR_TABLES("dhcp-configured", 500);

}

BOOST_FIXTURE_TEST_CASE(epDscpTest, AccessFlowManagerFixture) {
    setConnected();

    URI reqUri("/PolicyUniverse/PolicySpace/test/QosRequirement/req1/");
    ep0.reset(new Endpoint("0-0-0-0"));
    ep0->setAccessInterface("ep0-access");
    ep0->setAccessUplinkInterface("ep0-uplink");
    ep0->setQosPolicy(reqUri);
    portmapper.setPort(ep0->getAccessInterface().get(), 42);
    portmapper.setPort(ep0->getAccessUplinkInterface().get(), 24);
    portmapper.setPort(42, ep0->getAccessInterface().get());
    portmapper.setPort(24, ep0->getAccessUplinkInterface().get());
    epSrc.updateEndpoint(*ep0);

    {
        shared_ptr<modelgbp::policy::Universe> pUniverse =
                            modelgbp::policy::Universe::resolve(framework).get();
        Mutator mutator(framework, "policyreg");
        pSpace = pUniverse->addPolicySpace("test");
        reqCfg = pSpace->addQosRequirement("req1");
        mutator.commit();

        Mutator mutator2(framework, "framework");
        dscpCfg = reqCfg->addQosDscpMarking();
        dscpCfg->setMark(28);
        mutator2.commit();
    }

    initExpStatic();
    initExpEp(ep0);
    addDscpFlows(ep0);
    WAIT_FOR_TABLES("dscp-configured", 500);
}

BOOST_FIXTURE_TEST_CASE(learningBridge, AccessFlowManagerFixture) {
    setConnected();

    ep0.reset(new Endpoint("0-0-0-0"));
    ep0->setInterfaceName("ep0-int");
    ep0->setAccessInterface("ep0-access");
    ep0->setAccessUplinkInterface("ep0-uplink");
    portmapper.setPort(ep0->getAccessInterface().get(), 42);
    portmapper.setPort(ep0->getAccessUplinkInterface().get(), 24);
    portmapper.setPort(42, ep0->getAccessInterface().get());
    portmapper.setPort(24, ep0->getAccessUplinkInterface().get());
    epSrc.updateEndpoint(*ep0);

    LearningBridgeSource lbSource(&agent.getLearningBridgeManager());
    LearningBridgeIface if1;
    if1.setUUID("1");
    if1.setInterfaceName(ep0->getInterfaceName().get());
    if1.setTrunkVlans({ {0x400,0x4ff} });
    lbSource.updateLBIface(if1);

    initExpStatic();
    initExpEp(ep0);
    initExpLearningBridge();
    WAIT_FOR_TABLES("create", 500);
}

#define ADDF(flow) addExpFlowEntry(expTables, flow)
enum TABLE {
    DROP_LOG=0, SVC_BYPASS = 1, GRP = 2, SYS_IN_POL = 3, IN_POL = 4, SYS_OUT_POL = 5, OUT_POL = 6, TAP=7, OUT = 8, EXP_DROP=9
};

enum CaptureReason {
        NO_MATCH=0,
        POLICY_DENY=1,
        POLICY_PERMIT=2
    };

class AccessFlowTransitionFixture : public AccessFlowManagerFixture {
public:
    void onIO(const std::function<void()>& task) {
        auto done = std::make_shared<std::promise<void>>();
        auto result = done->get_future();
        agent.getAgentIOService().post([task, done]() {
            try {
                task();
                done->set_value();
            } catch (...) {
                done->set_exception(std::current_exception());
            }
        });
        BOOST_REQUIRE_MESSAGE(result.wait_for(std::chrono::seconds(5)) ==
                              std::future_status::ready,
                              "Agent IO task did not complete");
        result.get();
    }

    void drainIO() {
        // Endpoint work can enqueue set retirement; fence both queue levels.
        onIO([]() {});
        onIO([]() {});
    }

    bool rulesAvailable(const URI& uri) {
        PolicyManager::rule_list_t rules;
        agent.getPolicyManager().getSecGroupRules(uri, rules);
        return !rules.empty();
    }

    void createAllowGroups() {
        createObjects();
        createPolicyObjects();
        {
            Mutator mutator(framework, "policyreg");
            secGrp1 = space->addGbpSecGroup("transition-a");
            secGrp2 = space->addGbpSecGroup("transition-b");
            for (const auto& group : {secGrp1, secGrp2}) {
                group->addGbpSecGroupSubject("subject")
                    ->addGbpSecGroupRule("rule")
                    ->setDirection(DirectionEnumT::CONST_BIDIRECTIONAL)
                    .addGbpRuleToClassifierRSrc(
                        (group == secGrp1 ? classifier1 : classifier2)
                            ->getURI().toString());
            }
            mutator.commit();
        }
        WAIT_FOR(rulesAvailable(secGrp1->getURI()) &&
                 rulesAvailable(secGrp2->getURI()), 1000);
        BOOST_REQUIRE(rulesAvailable(secGrp1->getURI()));
        BOOST_REQUIRE(rulesAvailable(secGrp2->getURI()));
        drainIO();
    }

    shared_ptr<Endpoint> portEndpoint(const string& uuid) {
        const uint32_t access = 42, uplink = 24;
        auto ep = std::make_shared<Endpoint>(uuid);
        ep->setAccessInterface(uuid + "-access");
        ep->setAccessUplinkInterface(uuid + "-uplink");
        portmapper.setPort(ep->getAccessInterface().get(), access);
        portmapper.setPort(ep->getAccessUplinkInterface().get(), uplink);
        portmapper.setPort(access, ep->getAccessInterface().get());
        portmapper.setPort(uplink, ep->getAccessUplinkInterface().get());
        return ep;
    }

    void update(const shared_ptr<Endpoint>& ep) {
        onIO([this, ep]() { epSrc.updateEndpoint(*ep); });
        drainIO();
    }

    uint32_t groupSetId(const Endpoint& ep) {
        std::ostringstream key;
        bool first = true;
        for (const auto& group : ep.getSecurityGroups()) {
            if (!first) key << ',';
            key << group.toString();
            first = false;
        }
        return idGen.getId("secGroupSet", key.str());
    }

    FlowEntryList desiredFlows() {
        auto flows = std::make_shared<FlowEntryList>();
        onIO([this, flows]() {
            for (int table = 0; table < AccessFlowManager::NUM_FLOW_TABLES;
                 ++table) {
                FlowEntryList empty;
                FlowEdit edits;
                switchManager.diffTableState(table, empty, edits);
                for (const auto& edit : edits.edits)
                    flows->push_back(edit.second);
            }
        });
        return *flows;
    }

    void reconcileFrom(const FlowEntryList& installed) {
        onIO([this, installed]() {
            reader.flows = installed;
            switchManager.reconcile();
        });
        drainIO();
    }

    static bool securityFor(const FlowEdit::Entry& edit, uint32_t setId) {
        const auto* flow = edit.second->entry;
        return flow->table_id >= SYS_IN_POL && flow->table_id <= OUT_POL &&
            flow->match.flow.regs[0] == setId;
    }

    static bool mappingFor(const FlowEdit::Entry& edit, uint32_t setId) {
        if (edit.first == FlowEdit::DEL || edit.second->entry->table_id != GRP ||
            edit.second->entry->priority != 100)
            return false;
        std::ostringstream text, load;
        text << *edit.second;
        load << "load:0x" << std::hex << setId << "->NXM_NX_REG0[]";
        return text.str().find(load.str()) != string::npos;
    }

    static size_t retireCount(const FlowEdit& edits, uint32_t setId) {
        size_t count = 0;
        for (const auto& edit : edits.edits)
            if (edit.first == FlowEdit::DEL && securityFor(edit, setId))
                ++count;
        return count;
    }
};

BOOST_FIXTURE_TEST_CASE(secgroup_transition_prepares_maps_then_retires,
                        AccessFlowTransitionFixture) {
    createAllowGroups();
    ep0 = portEndpoint("transition-endpoint");
    ep0->addSecurityGroup(secGrp1->getURI());
    update(ep0);
    const uint32_t oldSet = groupSetId(*ep0);

    exec.startRecording();
    ep0->addSecurityGroup(secGrp2->getURI());
    const uint32_t newSet = groupSetId(*ep0);
    update(ep0);
    const FlowEdit edits = exec.takeFlowEdits();
    size_t lastPrepare = 0, firstMap = edits.edits.size(), lastMap = 0;
    size_t firstRetire = edits.edits.size(), prepared = 0, mapped = 0;
    size_t preparedIngress = 0, preparedEgress = 0;
    for (size_t i = 0; i < edits.edits.size(); ++i) {
        const auto& edit = edits.edits[i];
        if (edit.first == FlowEdit::ADD && securityFor(edit, newSet)) {
            lastPrepare = i;
            ++prepared;
            if (edit.second->entry->table_id == IN_POL) ++preparedIngress;
            if (edit.second->entry->table_id == OUT_POL) ++preparedEgress;
        }
        if (mappingFor(edit, newSet)) {
            firstMap = std::min(firstMap, i);
            lastMap = i;
            ++mapped;
        }
        if (edit.first == FlowEdit::DEL && securityFor(edit, oldSet))
            firstRetire = std::min(firstRetire, i);
    }
    BOOST_REQUIRE(prepared > 0);
    BOOST_REQUIRE(preparedIngress > 0);
    BOOST_REQUIRE(preparedEgress > 0);
    BOOST_REQUIRE_EQUAL(mapped, 2);
    BOOST_REQUIRE(firstRetire < edits.edits.size());
    BOOST_CHECK(lastPrepare < firstMap);
    BOOST_CHECK(lastMap < firstRetire);
}

BOOST_FIXTURE_TEST_CASE(failed_mapping_retains_old_set_until_clean_sync,
                        AccessFlowTransitionFixture) {
    createAllowGroups();
    ep0 = portEndpoint("failed-map-endpoint");
    ep0->addSecurityGroup(secGrp1->getURI());
    update(ep0);
    const uint32_t oldSet = groupSetId(*ep0);
    FlowEntryList installed = desiredFlows();

    exec.startRecording();
    exec.failNextFlowWrite(GRP);
    ep0->addSecurityGroup(secGrp2->getURI());
    const uint32_t newSet = groupSetId(*ep0);
    update(ep0);
    const FlowEdit failed = exec.takeFlowEdits();
    BOOST_CHECK_EQUAL(retireCount(failed, oldSet), 0);
    size_t attemptedMappings = 0;
    for (const auto& edit : failed.edits) {
        if (mappingFor(edit, newSet)) ++attemptedMappings;
        // The rule writes succeeded. Only the mapping write was rejected.
        if (edit.first == FlowEdit::ADD && securityFor(edit, newSet))
            installed.push_back(edit.second);
    }
    BOOST_REQUIRE_EQUAL(attemptedMappings, 2);

    reconcileFrom(installed);
    const FlowEdit recovered = exec.takeFlowEdits();
    size_t lastMap = 0, mappings = 0, firstRetire = recovered.edits.size();
    for (size_t i = 0; i < recovered.edits.size(); ++i) {
        const auto& edit = recovered.edits[i];
        if (mappingFor(edit, newSet)) {
            lastMap = i;
            ++mappings;
        }
        if (edit.first == FlowEdit::DEL && securityFor(edit, oldSet))
            firstRetire = std::min(firstRetire, i);
    }
    BOOST_REQUIRE(mappings > 0);
    BOOST_REQUIRE(firstRetire < recovered.edits.size());
    BOOST_CHECK(lastMap < firstRetire);
}

BOOST_FIXTURE_TEST_CASE(warm_start_caches_existing_endpoint_flows,
                        AccessFlowTransitionFixture) {
    ep0 = portEndpoint("warm-endpoint");
    ep0->addIP("10.0.0.2");
    ep0->addServiceIP("10.96.0.1");
    initExpEp(ep0);
    ADDF(Bldr().table(SVC_BYPASS).priority(10).ip().in(24)
         .isIpSrc("10.96.0.1").isIpDst("10.0.0.2")
         .actions().load(OUTPORT, 42)
         .meta(flow::meta::access_meta::INGRESS_DIR,
               flow::meta::access_meta::MASK).go(TAP).done());
    ADDF(Bldr().table(SVC_BYPASS).priority(10).ip().in(42).noVlan()
         .isIpSrc("10.0.0.2").isIpDst("10.96.0.1")
         .actions().load(OUTPORT, 24)
         .meta(flow::meta::access_meta::EGRESS_DIR,
               flow::meta::access_meta::MASK).go(TAP).done());
    FlowEntryList installed = expTables[GRP];
    installed.insert(installed.end(), expTables[SVC_BYPASS].begin(),
                     expTables[SVC_BYPASS].end());
    BOOST_REQUIRE_EQUAL(installed.size(), 4);

    onIO([this]() { switchManager.startInSync(); });
    exec.startRecording();
    update(ep0);
    BOOST_CHECK(exec.takeFlowEdits().edits.empty());
    reconcileFrom(installed);
    const FlowEdit edits = exec.takeFlowEdits();
    for (const auto& edit : edits.edits)
        BOOST_CHECK_MESSAGE(!(edit.first == FlowEdit::DEL &&
                              (edit.second->entry->table_id == GRP ||
                               edit.second->entry->table_id == SVC_BYPASS)),
                            "Warm startup deleted an existing endpoint flow");
}

BOOST_FIXTURE_TEST_CASE(secGrp, AccessFlowManagerFixture) {
    LOG(DEBUG) << "AccessFlowManagerFixture::secGrp";
    createObjects();
    createPolicyObjects();
    shared_ptr<modelgbp::gbp::Subnets> rs;
    {
        Mutator mutator(framework, "policyreg");
        rs = space->addGbpSubnets("subnets_rule0");

        rs->addGbpSubnet("subnets_rule0_1")
            ->setAddress("0.0.0.0")
            .setPrefixLen(0);
        rs->addGbpSubnet("subnets_rule0_2")
            ->setAddress("0::")
            .setPrefixLen(0);

        shared_ptr<modelgbp::gbp::SecGroupRule> r1, r2, r3, r4, r5 ;
        secGrp1 = space->addGbpSecGroup("secgrp1");

        r1 = secGrp1->addGbpSecGroupSubject("1_subject1")
                ->addGbpSecGroupRule("1_1_rule1");
        r1->setDirection(DirectionEnumT::CONST_IN).setOrder(100)
            .addGbpRuleToClassifierRSrc(classifier1->getURI().toString());
        r1->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        r2 = secGrp1->addGbpSecGroupSubject("1_subject1")
                ->addGbpSecGroupRule("1_1_rule2");
        r2->setDirection(DirectionEnumT::CONST_IN).setOrder(150)
            .addGbpRuleToClassifierRSrc(classifier8->getURI().toString());
        r2->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        r3 = secGrp1->addGbpSecGroupSubject("1_subject1")
            ->addGbpSecGroupRule("1_1_rule3");
        r3->setDirection(DirectionEnumT::CONST_OUT).setOrder(200)
            .addGbpRuleToClassifierRSrc(classifier2->getURI().toString());

        r4 = secGrp1->addGbpSecGroupSubject("1_subject1")
                ->addGbpSecGroupRule("1_1_rule4");
        r4->setDirection(DirectionEnumT::CONST_IN).setOrder(300)
            .addGbpRuleToClassifierRSrc(classifier6->getURI().toString());
        r4->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        r5 = secGrp1->addGbpSecGroupSubject("1_subject1")
                 ->addGbpSecGroupRule("1_1_rule5");
        r5->setDirection(DirectionEnumT::CONST_IN).setOrder(400)
            .addGbpRuleToClassifierRSrc(classifier7->getURI().toString());
        r5->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());


        mutator.commit();
    }

    ep0.reset(new Endpoint("0-0-0-0"));
    epSrc.updateEndpoint(*ep0);

    initExpStatic();
    WAIT_FOR_TABLES("empty-secgrp", 500);

    ep0->addSecurityGroup(secGrp1->getURI());
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();
    initExpSecGrpSet1();
    WAIT_FOR_TABLES("one-secgrp", 500);

    LOG(DEBUG) << "two-secgrp-nocon";
    ep0->addSecurityGroup(opflex::modb::URI("/PolicyUniverse/PolicySpace"
                                            "/tenant0/GbpSecGroup/secgrp2/"));
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();
    initExpSecGrpSet12(false);
    WAIT_FOR_TABLES("two-secgrp-nocon", 500);

    {
        shared_ptr<modelgbp::gbp::SecGroupRule> r1, r2, r3;

        Mutator mutator(framework, "policyreg");
        secGrp2 = space->addGbpSecGroup("secgrp2");
        r1 = secGrp2->addGbpSecGroupSubject("2_subject1")
                ->addGbpSecGroupRule("2_1_rule1");
        r1->addGbpRuleToClassifierRSrc(classifier0->getURI().toString());
        r1->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        r2 = secGrp2->addGbpSecGroupSubject("2_subject1")
                ->addGbpSecGroupRule("2_1_rule2");
        r2->setDirection(DirectionEnumT::CONST_BIDIRECTIONAL).setOrder(20)
            .addGbpRuleToClassifierRSrc(classifier5->getURI().toString());

        r3 = secGrp2->addGbpSecGroupSubject("2_subject1")
            ->addGbpSecGroupRule("2_1_rule3");
        r3->setDirection(DirectionEnumT::CONST_OUT).setOrder(30)
            .addGbpRuleToClassifierRSrc(classifier9->getURI().toString());
        r3->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());
        mutator.commit();
    }

    clearExpFlowTables();
    initExpStatic();
    initExpSecGrpSet12(true);
    WAIT_FOR_TABLES("two-secgrp", 500);

    {
        Mutator mutator(framework, "policyreg");
        rs = space->addGbpSubnets("subnets_rule1");

        rs->addGbpSubnet("subnets_rule1_1")
            ->setAddress("192.168.0.0")
            .setPrefixLen(16);
        rs->addGbpSubnet("subnets_rule1_2")
            ->setAddress("fd80::")
            .setPrefixLen(32);

        secGrp1->addGbpSecGroupSubject("1_subject1")
            ->addGbpSecGroupRule("1_1_rule1")
            ->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        secGrp1->addGbpSecGroupSubject("1_subject1")
            ->addGbpSecGroupRule("1_1_rule2")
            ->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        secGrp1->addGbpSecGroupSubject("1_subject1")
            ->addGbpSecGroupRule("1_1_rule3")
            ->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        mutator.commit();
    }
    clearExpFlowTables();
    initExpStatic();
    initExpSecGrpSet12(true, 1);
    WAIT_FOR_TABLES("remote-secgrp", 500);

    {
        Mutator mutator(framework, "policyreg");

        rs->addGbpSubnet("subnets_rule1_3")
            ->setAddress("10.0.0.0")
            .setPrefixLen(8);
        rs->addGbpSubnet("subnets_rule1_4")
            ->setAddress("fd34:9c39:1374:358c::")
            .setPrefixLen(64);

        mutator.commit();
    }

    clearExpFlowTables();
    initExpStatic();
    initExpSecGrpSet12(true, 2);
    WAIT_FOR_TABLES("remote-addsubnets", 500);
}

BOOST_FIXTURE_TEST_CASE(syssecgrp, AccessFlowManagerFixture) {
    createObjects();
    createPolicyObjects();
    shared_ptr<modelgbp::gbp::Subnets> rs;
    {
        Mutator mutator(framework, "policyreg");
        rs = space->addGbpSubnets("subnets_rule0");

        rs->addGbpSubnet("subnets_rule0_1")
            ->setAddress("0.0.0.0")
            .setPrefixLen(0);
        rs->addGbpSubnet("subnets_rule0_2")
            ->setAddress("0::")
            .setPrefixLen(0);

        shared_ptr<modelgbp::gbp::SecGroupRule> r1, r2, r3, r4, r5 ;
        sysSecGrp1 = space->addGbpSecGroup("ostack_SystemSecurityGroup");

        r1 = sysSecGrp1->addGbpSecGroupSubject("2_subject1")
                ->addGbpSecGroupRule("2_1_rule1");
        r1->addGbpRuleToClassifierRSrc(classifier0->getURI().toString());
        r1->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());

        r2 = sysSecGrp1->addGbpSecGroupSubject("2_subject1")
                ->addGbpSecGroupRule("2_1_rule2");
        r2->setDirection(DirectionEnumT::CONST_BIDIRECTIONAL).setOrder(20)
            .addGbpRuleToClassifierRSrc(classifier5->getURI().toString());

        r3 = sysSecGrp1->addGbpSecGroupSubject("2_subject1")
            ->addGbpSecGroupRule("2_1_rule3");
        r3->setDirection(DirectionEnumT::CONST_OUT).setOrder(30)
            .addGbpRuleToClassifierRSrc(classifier9->getURI().toString());
        r3->addGbpSecGroupRuleToRemoteAddressRSrc(rs->getURI().toString());
        mutator.commit();

    }

    ep0.reset(new Endpoint("0-0-0-0"));
    epSrc.updateEndpoint(*ep0);

    initExpStatic();
    WAIT_FOR_TABLES("empty-secgrp", 500);

    ep0->addSecurityGroup(sysSecGrp1->getURI());
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();
    initExpSysSecGrpSet1();
    WAIT_FOR_TABLES("syssecgrp", 500);
}

BOOST_FIXTURE_TEST_CASE(denyrule, AccessFlowManagerFixture) {
    createObjects();
    createPolicyObjects();
    shared_ptr<modelgbp::gbp::Subnets> rs1;
    {
       Mutator mutator(framework, "policyreg");
       rs1 = space->addGbpSubnets("subnets_rule_1");
       rs1->addGbpSubnet("subnets_rule1_1")
          ->setAddress("192.169.0.0")
          .setPrefixLen(16);

       shared_ptr<modelgbp::gbp::SecGroupRule> r1, r2, r3, r4;
        //secgrp 3
       secGrp3 = space->addGbpSecGroup("secgrp3");
        //action 1
       action1 = space->addGbpAllowDenyAction("action1");
       action1->setAllow(0).setOrder(5);
       //action 2
       action2 =  space->addGbpLogAction("action2");
       //security group rule
       r1 = secGrp3->addGbpSecGroupSubject("1_subject1")
                   ->addGbpSecGroupRule("1_1_rule1");
       r1->setDirection(DirectionEnumT::CONST_OUT).setOrder(100)
          .addGbpRuleToClassifierRSrc(classifier2->getURI().toString());
       r1->addGbpSecGroupRuleToRemoteAddressRSrc(rs1->getURI().toString());
       r1->addGbpRuleToActionRSrcAllowDenyAction(action1->getURI().toString())
         ->setTargetAllowDenyAction(action1->getURI());
       r1->addGbpRuleToActionRSrcLogAction(action2->getURI().toString())
         ->setTargetLogAction(action2->getURI());
       r2 = secGrp3->addGbpSecGroupSubject("1_subject1")
         ->addGbpSecGroupRule("1_1_rule2");
       r2->setDirection(DirectionEnumT::CONST_IN).setOrder(150)
         .addGbpRuleToClassifierRSrc(classifier1->getURI().toString());
       r2->addGbpSecGroupRuleToRemoteAddressRSrc(rs1->getURI().toString());
       r2->addGbpRuleToActionRSrcAllowDenyAction(action1->getURI().toString())
         ->setTargetAllowDenyAction(action1->getURI());
       r2->addGbpRuleToActionRSrcLogAction(action2->getURI().toString())
         ->setTargetLogAction(action2->getURI());
       r3 = secGrp3->addGbpSecGroupSubject("1_subject1")
          ->addGbpSecGroupRule("1_1_rule3");
       r3->setDirection(DirectionEnumT::CONST_BIDIRECTIONAL).setOrder(200)
           .addGbpRuleToClassifierRSrc(classifier5->getURI().toString());
       r3->addGbpSecGroupRuleToRemoteAddressRSrc(rs1->getURI().toString());
       r3->addGbpRuleToActionRSrcAllowDenyAction(action1->getURI().toString())
         ->setTargetAllowDenyAction(action1->getURI());
       r3->addGbpRuleToActionRSrcLogAction(action2->getURI().toString())
         ->setTargetLogAction(action2->getURI());

       mutator.commit();
     }

    ep0.reset(new Endpoint("0-0-0-0"));
    epSrc.updateEndpoint(*ep0);

    initExpStatic();
    WAIT_FOR_TABLES("empty-secgrp", 500);

    ep0->addSecurityGroup(opflex::modb::URI("/PolicyUniverse/PolicySpace"
                                            "/tenant0/GbpSecGroup/secgrp3/"));
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();

    initExpSecGrp3(1);
    WAIT_FOR_TABLES("deny-rule", 500);
}

BOOST_FIXTURE_TEST_CASE(egressDnsRule, AccessFlowManagerFixture) {
    using namespace modelgbp::epdr;
    createObjects();
    createPolicyObjects();
    {
       Mutator mutator(framework, "policyreg");
       shared_ptr<modelgbp::gbp::SecGroup> sec4;
        //secgrp 4
       sec4 = space->addGbpSecGroup("sec4");
       //classifier 100
       classifier100 = space->addGbpeL24Classifier("classifier100");
       classifier100->setEtherT(modelgbp::l2::EtherTypeEnumT::CONST_IPV4);
       classifier101 = space->addGbpeL24Classifier("classifier101");
       classifier101->setEtherT(modelgbp::l2::EtherTypeEnumT::CONST_IPV6);
       //action 1
       action1 = space->addGbpAllowDenyAction("action1");
       action1->setAllow(0).setOrder(5);
       //security group rule
       sec4->addGbpSecGroupSubject("sec4_sub1")->addGbpSecGroupRule("sec4_sub1_rule1")
           ->setOrder(15).setDirection(DirectionEnumT::CONST_OUT)
           .addGbpRuleToClassifierRSrc(classifier100->getURI().toString());
       sec4->addGbpSecGroupSubject("sec4_sub1")->addGbpSecGroupRule("sec4_sub1_rule1")
           ->addGbpDnsName(std::string("cnn.com"));
       sec4->addGbpSecGroupSubject("sec4_sub1")->addGbpSecGroupRule("sec4_sub1_rule2")
           ->setOrder(20).setDirection(DirectionEnumT::CONST_OUT)
           .addGbpRuleToClassifierRSrc(classifier101->getURI().toString());
       sec4->addGbpSecGroupSubject("sec4_sub1")->addGbpSecGroupRule("sec4_sub1_rule2")
           ->addGbpDnsName(std::string("facebook.com"));
       mutator.commit();
       Mutator mutator1(framework, "policyelement");
       auto dDU = DnsDiscovered::resolve(framework);
       auto dnsEntry = dDU.get()->addEpdrDnsEntry(std::string("cnn.com"));
       dnsEntry->addEpdrDnsMappedAddress(std::string("151.101.1.67"));
       dnsEntry->addEpdrDnsMappedAddress(std::string("151.101.193.67"));
       auto dnsAnswer = dDU.get()->addEpdrDnsAnswer(std::string("cnn.com"));
       dnsAnswer->addEpdrDnsAnswerToResultRSrc(dnsEntry->getURI().toString());
       auto dnsEntry2 = dDU.get()->addEpdrDnsEntry(std::string("facebook.com"));
       dnsEntry2->addEpdrDnsMappedAddress(std::string("2a03:2880:f14b:82:face:b00c:0:25de"));
       auto dnsAnswer2 = dDU.get()->addEpdrDnsAnswer(std::string("facebook.com"));
       dnsAnswer2->addEpdrDnsAnswerToResultRSrc(dnsEntry2->getURI().toString());
       mutator1.commit();
     }

    ep0.reset(new Endpoint("0-0-0-0"));
    epSrc.updateEndpoint(*ep0);

    initExpStatic();
    WAIT_FOR_TABLES("empty-secgrp", 500);

    ep0->addSecurityGroup(opflex::modb::URI("/PolicyUniverse/PolicySpace"
                                            "/tenant0/GbpSecGroup/sec4/"));
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();
    std::vector<std::pair<std::string,uint16_t>> namedSvcPorts = {
        std::make_pair("151.101.1.67",0),std::make_pair("151.101.193.67",0),
        std::make_pair("2a03:2880:f14b:82:face:b00c:0:25de",0)};
    initExpSecGrp4(namedSvcPorts);

    WAIT_FOR_TABLES("egress-dns-rule", 500);
    shared_ptr<modelgbp::gbp::SecGroup> sec5;
    Mutator mutator2(framework, "policyreg");
    //secgrp 5
    sec5 = space->addGbpSecGroup("sec5");
    sec5->addGbpSecGroupSubject("sec5_sub1")->addGbpSecGroupRule("sec5_sub1_rule1")
        ->setOrder(15).setDirection(DirectionEnumT::CONST_OUT)
        .addGbpRuleToClassifierRSrc(classifier100->getURI().toString());
    sec5->addGbpSecGroupSubject("sec5_sub1")->addGbpSecGroupRule("sec5_sub1_rule1")
        ->addGbpDnsName(std::string("_jabber._tcp.gmail.com"));
    mutator2.commit();
    Mutator mutator3(framework, "policyelement");
    auto dDU = DnsDiscovered::resolve(framework);
    auto dnsEntry3 = dDU.get()->addEpdrDnsEntry(std::string("_jabber._tcp.gmail.com"));
    dnsEntry3->addEpdrDnsSrv("xmpp-server.l.google.com",5269);
    dnsEntry3->addEpdrDnsSrv("alt1.xmpp-server.l.google.com",5269);
    dnsEntry3->addEpdrDnsSrv("alt2.xmpp-server.l.google.com",5269);
    auto dnsEntry4 = dDU.get()->addEpdrDnsEntry(std::string("xmpp-server.l.google.com"));
    dnsEntry4->addEpdrDnsMappedAddress(std::string("64.233.171.125"));
    auto dnsEntry5 = dDU.get()->addEpdrDnsEntry(std::string("alt1.xmpp-server.l.google.com"));
    dnsEntry5->addEpdrDnsMappedAddress(std::string("64.233.171.126"));
    auto dnsAnswer3 = dDU.get()->addEpdrDnsAnswer(std::string("_jabber._tcp.gmail.com"));
    dnsAnswer3->addEpdrDnsAnswerToResultRSrc(dnsEntry3->getURI().toString());
    dnsAnswer3->addEpdrDnsAnswerToResultRSrc(dnsEntry4->getURI().toString());
    dnsAnswer3->addEpdrDnsAnswerToResultRSrc(dnsEntry5->getURI().toString());
    mutator3.commit();
    ep1.reset(new Endpoint("0-0-0-1"));
    epSrc.updateEndpoint(*ep1);

    ep1->addSecurityGroup(opflex::modb::URI("/PolicyUniverse/PolicySpace"
                                            "/tenant0/GbpSecGroup/sec5/"));
    epSrc.updateEndpoint(*ep1);
    std::vector<std::pair<std::string,uint16_t>> namedSvcPorts2 = {
        std::make_pair("64.233.171.125",5269), std::make_pair("64.233.171.126",5269)};
    initExpSecGrp5(namedSvcPorts2);
    WAIT_FOR_TABLES("egress-dns-rule-srv", 500);
}

BOOST_FIXTURE_TEST_CASE(permitLog, AccessFlowManagerFixture) {
    createObjects();
    createPolicyObjects();
    shared_ptr<modelgbp::gbp::Subnets> subnets1;
    {
       Mutator mutator(framework, "policyreg");
       subnets1 = space->addGbpSubnets("subnets1");
       subnets1->addGbpSubnet("subnets1")
          ->setAddress("10.0.0.0")
          .setPrefixLen(16);

        //secgrp 6
       auto secGrp6 = space->addGbpSecGroup("secgrp6");
        //actions
       action1 = space->addGbpAllowDenyAction("action1");
       action1->setAllow(1).setOrder(10);
       action2 =  space->addGbpLogAction("action2");
       //security group rule
       auto r1 = secGrp6->addGbpSecGroupSubject("1_subject1")
                   ->addGbpSecGroupRule("1_rule1");
       r1->setDirection(DirectionEnumT::CONST_OUT).setOrder(100)
          .addGbpRuleToClassifierRSrc(classifier1->getURI().toString());
       r1->addGbpSecGroupRuleToRemoteAddressRSrc(subnets1->getURI().toString());
       r1->addGbpRuleToActionRSrcAllowDenyAction(action1->getURI().toString())
         ->setTargetAllowDenyAction(action1->getURI());
       r1->addGbpRuleToActionRSrcLogAction(action2->getURI().toString())
         ->setTargetLogAction(action2->getURI());
       mutator.commit();
     }

    ep0.reset(new Endpoint("0-0-0-0"));
    epSrc.updateEndpoint(*ep0);

    initExpStatic();
    WAIT_FOR_TABLES("empty-secgrp", 500);

    ep0->addSecurityGroup(opflex::modb::URI("/PolicyUniverse/PolicySpace"
                                            "/tenant0/GbpSecGroup/secgrp6/"));
    epSrc.updateEndpoint(*ep0);

    clearExpFlowTables();
    initExpStatic();

    initExpSecGrp6();
    WAIT_FOR_TABLES("permitLog", 500);
}

void AccessFlowManagerFixture::addDscpFlows(shared_ptr<Endpoint>& ep) {
    uint32_t access = portmapper.FindPort(ep->getAccessInterface().get());
    if (access == OFPP_NONE) return;

    ADDF(Bldr().table(0).priority(65535).ipv6().in(access)
         .actions().setDscp(112).resubmit(access,1).done());

    ADDF(Bldr().table(0).priority(65535).ip().in(access)
         .actions().setDscp(112).resubmit(access,1).done());
}

void AccessFlowManagerFixture::initExpStatic() {
    ADDF(Bldr().table(OUT).priority(1).isMdAct(0)
         .actions().out(OUTPORT).done());
    ADDF(Bldr().table(OUT).priority(1)
         .isMdAct(opflexagent::flow::meta::access_out::PUSH_VLAN,
                  opflexagent::flow::meta::out::MASK)
         .actions().pushVlan().move(FD12, VLAN).out(OUTPORT).done());
    ADDF(Bldr().table(OUT).priority(1)
         .isMdAct(opflexagent::flow::meta::access_out::UNTAGGED_AND_PUSH_VLAN,
                  opflexagent::flow::meta::out::MASK)
         .actions().out(OUTPORT).pushVlan()
         .move(FD12, VLAN).out(OUTPORT).done());
    ADDF(Bldr().table(OUT).priority(1)
         .isMdAct(opflexagent::flow::meta::access_out::POP_VLAN,
                  opflexagent::flow::meta::out::MASK)
         .isVlanTci("0x1000/0x1000")
         .actions().popVlan().out(OUTPORT).done());
    ADDF(Bldr().table(TAP).priority(2)
         .cookie(ovs_ntohll(opflexagent::flow::cookie::DNS_RESPONSE_V4))
         .tcp()
         .isMdAct(opflexagent::flow::meta::access_meta::INGRESS_DIR,
                  opflexagent::flow::meta::access_meta::MASK)
         .isTpSrc(53)
         .actions().controller(65535).go(OUT).done());
    ADDF(Bldr().table(TAP).priority(2)
         .cookie(ovs_ntohll(opflexagent::flow::cookie::DNS_RESPONSE_V6))
         .tcp6()
         .isMdAct(opflexagent::flow::meta::access_meta::INGRESS_DIR,
                  opflexagent::flow::meta::access_meta::MASK)
         .isTpSrc(53)
         .actions().controller(65535).go(OUT).done());
    ADDF(Bldr().table(TAP).priority(2)
         .cookie(ovs_ntohll(opflexagent::flow::cookie::DNS_RESPONSE_V4))
         .udp()
         .isMdAct(opflexagent::flow::meta::access_meta::INGRESS_DIR,
                  opflexagent::flow::meta::access_meta::MASK)
         .isTpSrc(53)
         .actions().controller(65535).go(OUT).done());
    ADDF(Bldr().table(TAP).priority(2)
         .cookie(ovs_ntohll(opflexagent::flow::cookie::DNS_RESPONSE_V6))
         .udp6()
         .isMdAct(opflexagent::flow::meta::access_meta::INGRESS_DIR,
                  opflexagent::flow::meta::access_meta::MASK)
         .isTpSrc(53)
         .actions().controller(65535).go(OUT).done());
    ADDF(Bldr().table(TAP).priority(1)
         .actions().go(OUT).done());
    ADDF(Bldr().table(OUT_POL).priority(PolicyManager::MAX_POLICY_RULE_PRIORITY)
         .reg(SEPG, 1).actions().go(TAP).done());
    ADDF(Bldr().table(IN_POL).priority(PolicyManager::MAX_POLICY_RULE_PRIORITY)
         .reg(SEPG, 1).actions().go(TAP).done());
    ADDF(Bldr().table(DROP_LOG).priority(0)
            .actions().go(SVC_BYPASS).done());
    ADDF(Bldr().table(SVC_BYPASS).priority(1)
            .actions().go(GRP).done());
    ADDF(Bldr().table(SYS_IN_POL).priority(1).actions().go(IN_POL).done());
    ADDF(Bldr().table(SYS_OUT_POL).priority(1).actions().go(OUT_POL).done());
    for(int i=SVC_BYPASS; i<=OUT; i++) {
        ADDF(Bldr().table(i).priority(0)
        .cookie(ovs_ntohll(opflexagent::flow::cookie::TABLE_DROP_FLOW))
        .flags(OFPUTIL_FF_SEND_FLOW_REM).priority(0)
        .actions().dropLog(i).go(EXP_DROP).done());
    }
}

void AccessFlowManagerFixture::initExpDhcpEp(shared_ptr<Endpoint>& ep) {
    uint32_t access = portmapper.FindPort(ep->getAccessInterface().get());
    uint32_t uplink = portmapper.FindPort(ep->getAccessUplinkInterface().get());

    if (access == OFPP_NONE || uplink == OFPP_NONE) return;

    initExpEp(ep);
    if (ep->getDHCPv4Config()) {
        ADDF(Bldr()
             .table(GRP).priority(ep->getAccessIfaceVlan() ? 201 : 200).udp().in(access)
             .isVlan(ep->getAccessIfaceVlan().get())
             .isTpSrc(68).isTpDst(67)
             .actions()
             .load(OUTPORT, uplink)
             .meta((opflexagent::flow::meta::access_meta::EGRESS_DIR|
                    opflexagent::flow::meta::access_out::POP_VLAN),
                   opflexagent::flow::meta::ACCESS_MASK)
             .go(TAP).done());
        if (ep->isAccessAllowUntagged() && ep->getAccessIfaceVlan()) {
            ADDF(Bldr()
                 .table(GRP).priority(200).udp().in(access)
                 .isVlanTci("0x0000/0x1fff")
                 .isTpSrc(68).isTpDst(67)
                 .actions()
                 .load(OUTPORT, uplink)
                 .meta(opflexagent::flow::meta::access_meta::EGRESS_DIR,
                       opflexagent::flow::meta::ACCESS_MASK)
                 .go(TAP).done());
        }
    }
    if (ep->getDHCPv6Config()) {
        ADDF(Bldr()
             .table(GRP).priority(ep->getAccessIfaceVlan() ? 201 : 200).udp6().in(access)
             .isVlan(ep->getAccessIfaceVlan().get())
             .isTpSrc(546).isTpDst(547)
             .actions()
             .load(OUTPORT, uplink)
             .meta((opflexagent::flow::meta::access_meta::EGRESS_DIR|
                    opflexagent::flow::meta::access_out::POP_VLAN),
                   opflexagent::flow::meta::ACCESS_MASK)
             .go(TAP).done());
        if (ep->isAccessAllowUntagged() && ep->getAccessIfaceVlan()) {
            ADDF(Bldr()
                 .table(GRP).priority(200).udp6().in(access)
                 .isVlanTci("0x0000/0x1fff")
                 .isTpSrc(546).isTpDst(547)
                 .actions()
                 .load(OUTPORT, uplink)
                 .meta(opflexagent::flow::meta::access_meta::EGRESS_DIR,
                       opflexagent::flow::meta::ACCESS_MASK)
                 .go(TAP).done());
        }
    }
}

void AccessFlowManagerFixture::initExpEp(shared_ptr<Endpoint>& ep) {
    uint32_t access = portmapper.FindPort(ep->getAccessInterface().get());
    uint32_t uplink = portmapper.FindPort(ep->getAccessUplinkInterface().get());
    uint32_t zoneId = idGen.getId("conntrack", ep->getUUID());

    if (access == OFPP_NONE || uplink == OFPP_NONE) return;

    if (ep->getAccessIfaceVlan()) {
        ADDF(Bldr().table(GRP).priority(100).in(access)
             .isVlan(ep->getAccessIfaceVlan().get())
             .actions()
             .load(RD, zoneId).load(SEPG, 1)
             .load(OUTPORT, uplink)
             .meta((opflexagent::flow::meta::access_out::POP_VLAN|
                    opflexagent::flow::meta::access_meta::EGRESS_DIR),
                   opflexagent::flow::meta::ACCESS_MASK)
             .go(SYS_OUT_POL).done());
        if (ep->isAccessAllowUntagged()) {
            ADDF(Bldr().table(GRP).priority(99).in(access)
                 .isVlanTci("0x0000/0x1fff")
                 .actions()
                 .load(RD, zoneId).load(SEPG, 1)
                 .load(OUTPORT, uplink)
                 .meta(opflexagent::flow::meta::access_meta::EGRESS_DIR,
                       opflexagent::flow::meta::access_meta::MASK)
                 .go(SYS_OUT_POL).done());
        }
        ADDF(Bldr().table(GRP).priority(100).in(uplink)
             .actions().load(RD, zoneId).load(SEPG, 1).load(OUTPORT, access)
             .load(FD, ep->getAccessIfaceVlan().get())
             .meta((opflexagent::flow::meta::access_out::PUSH_VLAN|
                    opflexagent::flow::meta::access_meta::INGRESS_DIR),
                   opflexagent::flow::meta::ACCESS_MASK)
             .go(SYS_IN_POL).done());
    } else {
        ADDF(Bldr().table(GRP).priority(100).in(access)
             .noVlan()
             .actions().load(RD, zoneId).load(SEPG, 1)
             .load(OUTPORT, uplink)
             .meta(opflexagent::flow::meta::access_meta::EGRESS_DIR,
                   opflexagent::flow::meta::access_meta::MASK)
             .go(SYS_OUT_POL).done());
        ADDF(Bldr().table(GRP).priority(100).in(uplink)
             .actions().load(RD, zoneId).load(SEPG, 1)
             .load(OUTPORT, access)
             .meta(opflexagent::flow::meta::access_meta::INGRESS_DIR,
                   opflexagent::flow::meta::access_meta::MASK)
             .go(SYS_IN_POL).done());
    }
}

void AccessFlowManagerFixture::initExpLearningBridge() {
    ADDF(Bldr().table(GRP).priority(500).in(24)
         .isVlanTci("0x1400/0x1f00")
         .actions().outPort(42).done());
    ADDF(Bldr().table(GRP).priority(500).in(42)
         .isVlanTci("0x1400/0x1f00")
         .actions().outPort(24).done());
}

void AccessFlowManagerFixture::initExpSecGrpSet1() {
    uint32_t setId = idGen.getId("secGroupSet", secGrp1->getURI().toString());
    initExpSecGrp1(setId, 0);
}

void AccessFlowManagerFixture::initExpSecGrpSet12(bool second,
                                                  int remoteAddress) {
    uint32_t setId = idGen.getId("secGroupSet",
                                 secGrp1->getURI().toString() +
                                 ",/PolicyUniverse/PolicySpace/tenant0"
                                 "/GbpSecGroup/secgrp2/");
    initExpSecGrp1(setId, remoteAddress);
    if (second)
        initExpSecGrp2(setId);
}

void AccessFlowManagerFixture::initExpSysSecGrpSet1(){
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    PolicyManager::rule_list_t rules;
    agent.getPolicyManager().getSecGroupRules(sysSecGrp1->getURI(), rules);
    uint32_t ruleId;

    ADDF(Bldr().table(SYS_IN_POL).cookie(ovs_ntohll(opflexagent::flow::cookie::TABLE_DROP_FLOW))
        .flags(OFPUTIL_FF_SEND_FLOW_REM).priority(2)
        .actions().dropLog(SYS_IN_POL).go(EXP_DROP).done());

    ADDF(Bldr().table(SYS_OUT_POL).cookie(ovs_ntohll(opflexagent::flow::cookie::TABLE_DROP_FLOW))
        .flags(OFPUTIL_FF_SEND_FLOW_REM).priority(2)
        .actions().dropLog(SYS_OUT_POL).go(EXP_DROP).done());

    /* classifier 5 */
    ruleId = idGen.getId("l24classifierRule",
                         classifier5->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_IN_POL).priority(prio).cookie(ruleId)
         .isEth(0x8906).actions().go(IN_POL).done());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_OUT_POL).priority(prio).cookie(ruleId)
         .isEth(0x8906).actions().go(OUT_POL).done());

    /* classifier 9 */
    ruleId = idGen.getId("l24classifierRule",
                         classifier9->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_IN_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("-new+est-rel+rpl-inv+trk").tcp()
         .actions().go(IN_POL).done());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_IN_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("-new+rel-inv+trk").ip()
         .actions().go(IN_POL).done());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_IN_POL).priority(prio - 128)
         .isCtState("-trk").tcp()
         .actions().ct("table=2,zone=NXM_NX_REG6[0..15]").done());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_OUT_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("-trk")
         .tcp().isTpDst(22)
         .actions().ct("table=2,zone=NXM_NX_REG6[0..15]").done());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_OUT_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("+est+trk")
         .tcp().isTpDst(22)
         .actions()
         .go(OUT_POL).done());
    ADDF(Bldr(SEND_FLOW_REM).table(SYS_OUT_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("+new+trk")
         .tcp().isTpDst(22)
         .actions()
         .go(OUT_POL).done());

}

uint16_t AccessFlowManagerFixture::initExpSecGrp1(uint32_t setId,
                                                  int remoteAddress) {
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    PolicyManager::rule_list_t rules;
    agent.getPolicyManager().getSecGroupRules(secGrp1->getURI(), rules);
    uint32_t ruleId;

    /* classifer 1  */
    ruleId = idGen.getId("l24classifierRule",
                         classifier1->getURI().toString());
    if (remoteAddress) {
        ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio).cookie(ruleId)
             .tcp().reg(SEPG, setId).isIpSrc("192.168.0.0/16").isTpDst(80)
             .actions().go(TAP).done());
        if (remoteAddress > 1)
            ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio).cookie(ruleId)
                 .tcp().reg(SEPG, setId).isIpSrc("10.0.0.0/8").isTpDst(80)
                 .actions().go(TAP).done());
    }
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio).cookie(ruleId)
         .tcp().reg(SEPG, setId).isTpDst(80).actions().go(TAP).done());
    /* classifer 8  */
    ruleId = idGen.getId("l24classifierRule",
                         classifier8->getURI().toString());
    if (remoteAddress) {
        ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-128).cookie(ruleId)
             .tcp6().reg(SEPG, setId).isIpv6Src("fd80::/32").isTpDst(80)
             .actions().go(TAP).done());
        if (remoteAddress > 1)
            ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-128).cookie(ruleId)
                 .tcp6().reg(SEPG, setId)
                 .isIpv6Src("fd34:9c39:1374:358c::/64")
                 .isTpDst(80).actions().go(TAP).done());
    }
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-128).cookie(ruleId)
        .tcp6().reg(SEPG, setId).isTpDst(80)
        .actions().go(TAP).done());
    /* classifier 2  */
    ruleId = idGen.getId("l24classifierRule",
                         classifier2->getURI().toString());
    if (remoteAddress) {
        ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio-256).cookie(ruleId)
              .arp().reg(SEPG, setId).isTpa("192.168.0.0/16")
              .actions().go(TAP).done());
        if (remoteAddress > 1)
           ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio-256).cookie(ruleId)
                 .arp().reg(SEPG, setId).isTpa("10.0.0.0/8")
                 .actions().go(TAP).done());
    } else {
        ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio-256).cookie(ruleId)
             .arp().reg(SEPG, setId).actions().go(TAP).done());
    }
    /* classifier 6 */
    ruleId = idGen.getId("l24classifierRule",
                         classifier6->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-384).cookie(ruleId)
         .tcp().reg(SEPG, setId).isTpSrc(22)
         .isTcpFlags("+syn+ack").actions().go(TAP).done());
    /* classifier 7 */
    ruleId = idGen.getId("l24classifierRule",
                         classifier7->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-512).cookie(ruleId)
         .tcp().reg(SEPG, setId).isTpSrc(21)
         .isTcpFlags("+ack").actions().go(TAP).done());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-512).cookie(ruleId)
         .tcp().reg(SEPG, setId).isTpSrc(21)
         .isTcpFlags("+rst").actions().go(TAP).done());

    return 512;
}


uint16_t AccessFlowManagerFixture::initExpSecGrp2(uint32_t setId) {
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    PolicyManager::rule_list_t rules;
    agent.getPolicyManager().getSecGroupRules(secGrp2->getURI(), rules);
    uint32_t ruleId;

    /* classifier 5 */
    ruleId = idGen.getId("l24classifierRule",
                         classifier5->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio).cookie(ruleId)
         .reg(SEPG, setId).isEth(0x8906).actions().go(TAP).done());
    ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio).cookie(ruleId)
         .reg(SEPG, setId).isEth(0x8906).actions().go(TAP).done());

    /* classifier 9 */
    ruleId = idGen.getId("l24classifierRule",
                         classifier9->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("-new+est-rel+rpl-inv+trk").tcp().reg(SEPG, setId)
         .actions().go(TAP).done());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("-new+rel-inv+trk").ip().reg(SEPG, setId)
         .actions().go(TAP).done());
    ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio - 128)
         .isCtState("-trk").tcp().reg(SEPG, setId)
         .actions().ct("table=2,zone=NXM_NX_REG6[0..15]").done());
    ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("-trk")
         .tcp().reg(SEPG, setId).isTpDst(22)
         .actions().ct("table=2,zone=NXM_NX_REG6[0..15]").done());
    ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("+est+trk")
         .tcp().reg(SEPG, setId).isTpDst(22)
         .actions()
         .go(TAP).done());
    ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio - 128).cookie(ruleId)
         .isCtState("+new+trk")
         .tcp().reg(SEPG, setId).isTpDst(22)
         .actions().ct("commit,zone=NXM_NX_REG6[0..15]")
         .go(TAP).done());

    return 1;
}

uint16_t AccessFlowManagerFixture::initExpSecGrp3(int remoteAddress) {

    uint32_t setId = 2;
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    PolicyManager::rule_list_t rules;
    agent.getPolicyManager().getSecGroupRules(secGrp3->getURI(), rules);
    uint64_t ruleId;

     /* classifer 2  */
    ruleId = idGen.getId("l24classifierRule", classifier2->getURI().toString());
    if (remoteAddress) {
         ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio).cookie(ruleId)
             .arp().reg(SEPG, setId).actions()
             .dropLog(OUT_POL, POLICY_DENY, ruleId).go(EXP_DROP).done());
    }

    /* classifer 1  */
    ruleId = idGen.getId("l24classifierRule", classifier1->getURI().toString());
    if (remoteAddress) {
        ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-128).cookie(ruleId)
        .tcp().reg(SEPG, setId).actions()
        .dropLog(IN_POL, POLICY_DENY, ruleId).go(EXP_DROP).done());

    }

    /* classifer 5  */
    ruleId = idGen.getId("l24classifierRule", classifier5->getURI().toString());
    if (remoteAddress) {
        ADDF(Bldr(SEND_FLOW_REM).table(IN_POL).priority(prio-256).cookie(ruleId)
             .reg(SEPG, setId).isEth(0x8906).actions()
             .dropLog(IN_POL, POLICY_DENY, ruleId).go(EXP_DROP).done());
        ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio-256).cookie(ruleId)
             .reg(SEPG, setId).isEth(0x8906).actions()
             .dropLog(OUT_POL, POLICY_DENY, ruleId).go(EXP_DROP).done());

    }
    return 512;
}

void AccessFlowManagerFixture::initExpSecGrp4(std::vector<std::pair<std::string,uint16_t>>& namedAddressSet) {
    using boost::asio::ip::address;
    uint32_t setId = 2;
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    uint64_t ruleId = idGen.getId("l24classifierRule", classifier100->getURI().toString());
    uint64_t rule6Id = idGen.getId("l24classifierRule", classifier101->getURI().toString());
    for( auto& pr : namedAddressSet) {
        auto destAddr = address::from_string(pr.first);
        if(destAddr.is_v4()) {
            ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio).cookie(ruleId)
             .ip().reg(SEPG, setId).isIpDst(pr.first).actions()
             .go(TAP).done());
        } else {
            ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio-128).cookie(rule6Id)
             .ipv6().reg(SEPG, setId).isIpv6Dst(pr.first).actions()
             .go(TAP).done());
        }
    }
}

void AccessFlowManagerFixture::initExpSecGrp5(std::vector<std::pair<std::string,uint16_t>>& namedAddressSet) {
    using boost::asio::ip::address;
    uint32_t setId = 3;
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    uint64_t ruleId = idGen.getId("l24classifierRule", classifier100->getURI().toString());
    for( auto& pr : namedAddressSet) {
        auto destAddr = address::from_string(pr.first);
        if(destAddr.is_v4()) {
            ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio).cookie(ruleId)
             .tcp().reg(SEPG, setId).isIpDst(pr.first).isTpDst(pr.second).actions()
             .go(TAP).done());
        }
    }
}
void AccessFlowManagerFixture::initExpSecGrp6() {
    uint32_t setId = 2;
    uint16_t prio = PolicyManager::MAX_POLICY_RULE_PRIORITY;
    uint64_t ruleId = idGen.getId("l24classifierRule", classifier1->getURI().toString());
    ADDF(Bldr(SEND_FLOW_REM).table(OUT_POL).priority(prio).cookie(ruleId)
             .tcp().reg(SEPG, setId).isIpDst("10.0.0.0/16").isTpDst(80).actions()
             .permitLog(OUT_POL,EXP_DROP,ruleId).go(TAP).done());
}
BOOST_AUTO_TEST_SUITE_END()
