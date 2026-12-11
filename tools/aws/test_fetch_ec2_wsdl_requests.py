#!/usr/bin/env python3
"""Tests for fetch_ec2_wsdl_requests.py, on a WSDL in the EC2 WSDL's markup."""
from __future__ import annotations

import pytest

import fetch_ec2_wsdl_requests as f

WSDL = """<?xml version="1.0" encoding="UTF-8"?>
<definitions targetNamespace="http://ec2.amazonaws.com/doc/2014-02-01/" xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:tns="http://ec2.amazonaws.com/doc/2014-02-01/" xmlns="http://schemas.xmlsoap.org/wsdl/">
  <types>
    <xs:schema targetNamespace="http://ec2.amazonaws.com/doc/2014-02-01/" elementFormDefault="qualified">
      <xs:element name="DescribeInstances" type="tns:DescribeInstancesType"/>
      <xs:complexType name="DescribeInstancesType">
        <xs:sequence>
          <xs:element name="instancesSet" type="tns:DescribeInstancesInfoType"/>
          <xs:element name="maxResults" type="xs:int" minOccurs="0"/>
        </xs:sequence>
      </xs:complexType>
      <xs:complexType name="DescribeInstancesInfoType">
        <xs:sequence>
          <xs:element name="item" type="tns:DescribeInstancesItemType" minOccurs="0" maxOccurs="unbounded"/>
        </xs:sequence>
      </xs:complexType>
      <xs:complexType name="DescribeInstancesItemType">
        <xs:sequence><xs:element name="instanceId" type="xs:string"/></xs:sequence>
      </xs:complexType>
      <xs:element name="DescribeInstanceAttribute" type="tns:DescribeInstanceAttributeType"/>
      <xs:complexType name="DescribeInstanceAttributeType">
        <xs:sequence>
          <xs:element name="instanceId" type="xs:string"/>
          <xs:group ref="tns:DescribeInstanceAttributesGroup"/>
        </xs:sequence>
      </xs:complexType>
      <xs:group name="DescribeInstanceAttributesGroup">
        <xs:choice><xs:element name="userData" type="tns:EmptyElementType"/></xs:choice>
      </xs:group>
      <xs:complexType name="EmptyElementType"/>
    </xs:schema>
  </types>
  <portType name="AmazonEC2PortType">
    <operation name="DescribeInstances"/>
    <operation name="DescribeInstanceAttribute"/>
  </portType>
</definitions>"""


def test_each_operation_keeps_its_request_type_as_a_tree():
    namespace, operations = f.read_requests(WSDL)
    assert namespace == "http://ec2.amazonaws.com/doc/2014-02-01/"
    assert operations["DescribeInstances"] == {"instancesSet": {"item": {"instanceId": "string"}}, "maxResults": "int"}


def test_a_group_the_type_refers_to_is_read_as_its_elements():
    _, operations = f.read_requests(WSDL)
    assert operations["DescribeInstanceAttribute"] == {"instanceId": "string", "userData": {}}


def test_a_wsdl_without_a_schema_is_refused():
    with pytest.raises(ValueError):
        f.read_requests('<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"/>')


def test_the_vendored_file_is_stale_once_the_wsdl_changes():
    built = f.build(WSDL)
    assert not f.stale(built, WSDL)
    assert f.stale(built, WSDL.replace('name="maxResults" type="xs:int"', 'name="maxResults" type="xs:long"'))
